package redis

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maximum number of idle connections kept per client
const MAX_IDLE = 5

type Client interface {
	// Close tears down the client for every holder: clients are shared
	// across middleware instances (see NewClient), so Close must only be
	// used where the caller owns all references, e.g. tests.
	Close()
	Ping() error
	Del(key string) error
	NewScript(script string) Script
}

// Traefik rebuilds its middleware chain (and therefore re-instantiates this
// plugin) on every dynamic configuration reload. Without sharing, each
// rate-limit middleware dialed its own pool on every reload and orphaned the
// previous one, holding thousands of mostly idle connections against the
// shared Redis. The registry hands the same client to every middleware
// configured with the same address, db, and password, across reloads.
var (
	registryMu sync.Mutex
	registry   = make(map[string]*ClientImpl)
)

type ClientImpl struct {
	mu                sync.Mutex
	conns             chan net.Conn
	addr              string
	maxIdle           int
	dialTimeout       time.Duration
	auth              string
	db                int
	connectionTimeout time.Duration
	closed            bool
	registryKey       string
}

// NewClient returns the shared redis client for this (addr, db, password,
// timeout), creating it if needed. Connections are dialed lazily on first
// use: most middleware instances never see traffic, and eager dialing
// multiplied by configuration reloads was the dominant source of connection
// churn.
func NewClient(addr string, db uint, authpassword string, connectionTimeout time.Duration) (Client, error) {
	// the timeout is part of the key so middlewares configured with
	// different timeouts keep their own command deadlines, as before sharing
	key := fmt.Sprintf("%s|%d|%s|%s", addr, db, authpassword, connectionTimeout)

	registryMu.Lock()
	defer registryMu.Unlock()

	if existing, ok := registry[key]; ok {
		return existing, nil
	}

	r := &ClientImpl{
		conns:             make(chan net.Conn, MAX_IDLE),
		addr:              addr,
		maxIdle:           MAX_IDLE,
		dialTimeout:       connectionTimeout * 2,
		auth:              authpassword,
		connectionTimeout: connectionTimeout,
		db:                int(db),
		registryKey:       key,
	}
	registry[key] = r

	return r, nil
}

func (r *ClientImpl) newConn() (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", r.addr, r.dialTimeout)
	if err != nil {
		return nil, err
	}
	if r.auth != "" {
		resp, err := sendCommand(conn, r.connectionTimeout, "AUTH", r.auth)
		if err != nil {
			conn.Close()
			return nil, err
		}
		if resp.Success != RESP_SUCCESS || resp.Result != "OK" {
			conn.Close()
			return nil, fmt.Errorf("not able to authenticate (%s)", resp.Result)
		}
	}
	resp, err := sendCommand(conn, r.connectionTimeout, "SELECT", fmt.Sprintf("%d", r.db))
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.Success != RESP_SUCCESS || resp.Result != "OK" {
		conn.Close()
		return nil, fmt.Errorf("not able to select db %d (%s)", r.db, resp.Result)
	}
	return conn, nil
}

// Get retrieves a connection from the pool
func (r *ClientImpl) get() (net.Conn, error) {
	select {
	case conn := <-r.conns:
		// a closed pool channel yields nil; fall through and dial
		if conn != nil {
			return conn, nil
		}
	default:
	}
	return r.newConn()
}

// Put returns a healthy connection back to the pool. Connections that saw a
// transport error must be Closed by the caller instead of returned: a closed
// connection put back in the pool poisons it for every later command.
func (r *ClientImpl) put(conn net.Conn) error {
	if conn == nil {
		return errors.New("nil connection cannot be added to the pool")
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// If the client is closed or the pool is full, just close the connection
	if r.closed || len(r.conns) >= r.maxIdle {
		conn.Close()
		return nil
	}

	r.conns <- conn
	return nil
}

// Close closes all the connections in the pool and removes the client from
// the shared registry so a later NewClient starts fresh.
func (r *ClientImpl) Close() {
	registryMu.Lock()
	if registry[r.registryKey] == r {
		delete(registry, r.registryKey)
	}
	registryMu.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return
	}
	r.closed = true

	close(r.conns)
	for conn := range r.conns {
		conn.Close()
	}
}

const (
	RESP_SUCCESS = iota
	RESP_FAIL
	RESP_SUCCESS_WITH_RESULT
	RESP_SUCCESS_WITH_RESULTS
	RESP_UNKNOWN
)

type RedisResult struct {
	Success int
	Result  interface{}
	Results []interface{}
}

// sendCommand sends a command to Redis and returns the response.
func sendCommand(conn net.Conn, connectionTimeout time.Duration, args ...string) (*RedisResult, error) {
	// Construct the RESP command
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("*%d\r\n", len(args))) // Array prefix
	for _, arg := range args {
		sb.WriteString(fmt.Sprintf("$%d\r\n%s\r\n", len(arg), arg)) // Bulk string for each argument
	}
	command := sb.String()

	// set read and write deadline
	err := conn.SetDeadline(time.Now().Add(connectionTimeout))
	if err != nil {
		return nil, fmt.Errorf("error setting deadline: %w", err)
	}

	// Send the command
	_, err = conn.Write([]byte(command))
	if err != nil {
		return nil, fmt.Errorf("error sending command: %w", err)
	}

	// Read the response
	reader := bufio.NewReader(conn)

	elt, err := readElement(reader)
	if err != nil {
		return nil, fmt.Errorf("error reading response: %w", err)
	}
	if elt.ElementType == ELEMENT_SIMPLE {
		return &RedisResult{
			Success: RESP_SUCCESS,
			Result:  elt.Value,
		}, nil
	}
	if elt.ElementType == ELEMENT_ERROR {
		return &RedisResult{
			Success: RESP_FAIL,
			Result:  elt.Value,
		}, nil
	}

	// simple element
	if elt.ElementType == ELEMENT_STRING || elt.ElementType == ELEMENT_INT {
		return &RedisResult{
			Success: RESP_SUCCESS_WITH_RESULT,
			Result:  elt.Value,
		}, nil
	}

	// array
	if elt.ElementType == ELEMENT_ARRAY {
		nb := elt.Value.(int)
		results := make([]interface{}, 0)

		for i := 0; i < nb; i++ {
			child, err := readElement(reader)
			if err != nil {
				return nil, fmt.Errorf("error reading command result: %w", err)
			}
			results = append(results, child.Value)
		}

		return &RedisResult{
			Success: RESP_SUCCESS_WITH_RESULTS,
			Results: results,
		}, nil
	}

	return &RedisResult{
		Success: RESP_UNKNOWN,
		Result:  elt.Value,
	}, fmt.Errorf("unknown command result: %w", err)
}

// coming from https://redis.io/docs/latest/develop/reference/protocol-spec/
const (
	ELEMENT_ARRAY = iota
	ELEMENT_STRING
	ELEMENT_INT
	ELEMENT_SIMPLE
	ELEMENT_ERROR
	ELEMENT_UNKNOWN
)

type Element struct {
	ElementType int
	Value       interface{}
}

func readElement(reader *bufio.Reader) (*Element, error) {
	response, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("error reading response: %w", err)
	}
	if response[len(response)-1] == '\n' && response[len(response)-2] == '\r' {
		response = response[:len(response)-2]
	}

	if response[0] == '-' {
		return &Element{
			ElementType: ELEMENT_ERROR,
			Value:       response[1:],
		}, nil
	}

	if response[0] == '+' {
		return &Element{
			ElementType: ELEMENT_SIMPLE,
			Value:       response[1:],
		}, nil
	}

	if response[0] == '$' {
		// length := 0
		// if v,err := strconv.Atoi(response[1:]);err==nil {
		// 	length = v
		// }

		response, err := reader.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("error reading response: %w", err)
		}
		if response[len(response)-1] == '\n' && response[len(response)-2] == '\r' {
			response = response[:len(response)-2]
		}

		return &Element{
			ElementType: ELEMENT_STRING,
			Value:       response,
		}, nil
	}

	if response[0] == '*' {
		size := 0
		if s, err := strconv.Atoi(response[1:]); err == nil {
			size = s
		}
		return &Element{
			ElementType: ELEMENT_ARRAY,
			Value:       size,
		}, nil
	}
	if response[0] == ':' {
		value := int64(0)
		if v, err := strconv.ParseInt(response[1:], 10, 64); err == nil {
			value = v
		}
		return &Element{
			ElementType: ELEMENT_INT,
			Value:       value,
		}, nil
	}

	return &Element{
		ElementType: ELEMENT_UNKNOWN,
		Value:       response[1:],
	}, nil
}

func (r *ClientImpl) Ping() error {
	conn, err := r.get()
	if err != nil {
		return err
	}

	res, err := sendCommand(conn, r.connectionTimeout, "PING")
	if err != nil {
		// the connection is broken; discard it instead of repooling
		conn.Close()
		return err
	}
	r.put(conn)

	if res.Success != RESP_SUCCESS && res.Result != "PONG" {
		return fmt.Errorf("PING result error: %s", res.Result)
	}
	return nil
}

func (r *ClientImpl) Del(key string) error {
	conn, err := r.get()
	if err != nil {
		return err
	}

	res, err := sendCommand(conn, r.connectionTimeout, "DEL", key)
	if err != nil {
		// the connection is broken; discard it instead of repooling
		conn.Close()
		return err
	}
	r.put(conn)

	if res.Success != RESP_SUCCESS && res.Result != "OK" {
		return fmt.Errorf("DEL result error: %s", res.Result)
	}
	return nil
}
