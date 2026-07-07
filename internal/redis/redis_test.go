package redis

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func startMockServer(stopChan chan struct{}, wg *sync.WaitGroup) int {
	// Listen on a random port
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		fmt.Println("Error starting TCP server:", err)
		return -1
	}

	// Get the assigned port and print it
	port := listener.Addr().(*net.TCPAddr).Port
	fmt.Printf("Mock server started on port %d\n", port)

	// Use WaitGroup to track active connections
	wg.Add(1)
	defer wg.Done()

	go func() {
		<-stopChan
		//fmt.Println("Stopping server...")
		listener.Close()
	}()

	go func() {
		for {
			// Accept new connections
			conn, err := listener.Accept()
			if err != nil {
				select {
				case <-stopChan:
					listener.Close()
					//fmt.Println("Server has been stopped.")
					return
				default:
					fmt.Println("Error accepting connection:", err)
					continue
				}
			}

			// Handle the connection in a new goroutine
			wg.Add(1)
			go handleConnection(conn, wg)
		}
	}()
	return port
}

// handleConnection processes a single client connection
func handleConnection(conn net.Conn, wg *sync.WaitGroup) {
	defer wg.Done()
	defer conn.Close()

	reader := bufio.NewReader(conn)
	for {
		// Read data from the client until newline
		message, err := reader.ReadString('\n')
		if err != nil {
			if err != io.EOF {
				fmt.Println("Error reading from connection:", err)
			}
			return
		}

		// to debug
		// fmt.Println(message)

		// Trim newline characters
		message = strings.TrimSpace(message)

		// Respond based on the received message
		if message == "PING" {
			conn.Write([]byte("+PONG\r\n"))
		}
		if message == "SELECT" {
			conn.Write([]byte("+OK\r\n"))
		}
		if message == "AUTH" {
			conn.Write([]byte("+OK\r\n"))
		}
		if message == "LOAD" { // ok it is SCRIPT LOAD ...
			conn.Write([]byte("$40\r\nffffffffffffffffffffffffffffffffffffffff\r\n"))
		}
		if message == "EVALSHA" {
			conn.Write([]byte("$3\r\naaa\r\n"))
		}
	}
}

func TestPool(t *testing.T) {
	t.Run("happy path: ping", func(t *testing.T) {
		stopChan := make(chan struct{})
		var wg sync.WaitGroup

		// Start the mock server in a separate goroutine
		port := startMockServer(stopChan, &wg)

		client, err := NewClient(fmt.Sprintf("localhost:%d", port), 0, "", 2*time.Second)
		assert.NotNil(t, client)
		assert.Nil(t, err)

		err = client.Ping()
		assert.Nil(t, err)

		client.Close()

		close(stopChan)
		wg.Wait()
	})

	t.Run("clients are shared per (addr, db, password)", func(t *testing.T) {
		stopChan := make(chan struct{})
		var wg sync.WaitGroup

		port := startMockServer(stopChan, &wg)
		addr := fmt.Sprintf("localhost:%d", port)

		client1, err := NewClient(addr, 0, "", 2*time.Second)
		assert.Nil(t, err)
		client2, err := NewClient(addr, 0, "", 2*time.Second)
		assert.Nil(t, err)
		assert.Same(t, client1, client2)

		// a different db gets its own client
		client3, err := NewClient(addr, 1, "", 2*time.Second)
		assert.Nil(t, err)
		assert.NotSame(t, client1, client3)

		// a different timeout gets its own client, preserving per-middleware
		// command deadlines
		client5, err := NewClient(addr, 0, "", 5*time.Second)
		assert.Nil(t, err)
		assert.NotSame(t, client1, client5)
		defer client5.Close()

		// closing evicts from the registry so the next NewClient starts fresh
		client1.Close()
		client4, err := NewClient(addr, 0, "", 2*time.Second)
		assert.Nil(t, err)
		assert.NotSame(t, client1, client4)

		// a shared client still works after a reload-style re-acquisition
		err = client4.Ping()
		assert.Nil(t, err)

		client3.Close()
		client4.Close()

		close(stopChan)
		wg.Wait()
	})

	t.Run("connections are dialed lazily", func(t *testing.T) {
		// no server is listening on this address; client creation must still
		// succeed because nothing is dialed until first use
		client, err := NewClient("localhost:1", 0, "", 100*time.Millisecond)
		assert.NotNil(t, client)
		assert.Nil(t, err)

		// the eager implementation prepopulated the pool at construction;
		// the lazy one must hold zero connections until first use
		assert.Equal(t, 0, len(client.(*ClientImpl).conns))

		err = client.Ping()
		assert.NotNil(t, err)

		client.Close()
	})

	t.Run("broken connections are not returned to the pool", func(t *testing.T) {
		stopChan := make(chan struct{})
		var wg sync.WaitGroup

		port := startMockServer(stopChan, &wg)

		client, err := NewClient(fmt.Sprintf("localhost:%d", port), 0, "", 2*time.Second)
		assert.Nil(t, err)

		// prime the pool with one healthy connection
		err = client.Ping()
		assert.Nil(t, err)

		// break the pooled connection
		impl := client.(*ClientImpl)
		assert.Equal(t, 1, len(impl.conns))
		conn := <-impl.conns
		conn.Close()
		impl.conns <- conn

		// the failing command must discard the broken connection, not repool it
		err = client.Ping()
		assert.NotNil(t, err)
		assert.Equal(t, 0, len(impl.conns))

		client.Close()

		close(stopChan)
		wg.Wait()
	})

	t.Run("script runs are safe under concurrent requests", func(t *testing.T) {
		stopChan := make(chan struct{})
		var wg sync.WaitGroup

		port := startMockServer(stopChan, &wg)

		client, err := NewClient(fmt.Sprintf("localhost:%d", port), 0, "", 2*time.Second)
		assert.Nil(t, err)

		// one ScriptImpl serves every concurrent request of a middleware;
		// exercise the sha-caching path from many goroutines so -race guards
		// the synchronization
		script := client.NewScript("return 'aaa'")
		var runners sync.WaitGroup
		for i := 0; i < 20; i++ {
			runners.Add(1)
			go func() {
				defer runners.Done()
				for j := 0; j < 10; j++ {
					res, err := script.Run([]string{})
					assert.Nil(t, err)
					assert.Equal(t, "aaa", res)
				}
			}()
		}
		runners.Wait()

		client.Close()

		close(stopChan)
		wg.Wait()
	})

	t.Run("happy path: run script", func(t *testing.T) {
		stopChan := make(chan struct{})
		var wg sync.WaitGroup

		// Start the mock server in a separate goroutine
		port := startMockServer(stopChan, &wg)

		client, err := NewClient(fmt.Sprintf("localhost:%d", port), 0, "", 2*time.Second)
		assert.NotNil(t, client)
		assert.Nil(t, err)

		script := client.NewScript("return 'aaa'")
		res, err := script.Run([]string{})
		assert.Nil(t, err)

		assert.Equal(t, "aaa", res)

		client.Close()

		close(stopChan)
		wg.Wait()
	})
}
