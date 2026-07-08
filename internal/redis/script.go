package redis

import (
	"fmt"
	"strings"
	"sync"
)

type Script interface {
	Run(keys []string, args ...interface{}) (interface{}, error)
}

type ScriptImpl struct {
	client *ClientImpl
	script string

	// one ScriptImpl serves every concurrent request of its middleware, so
	// the cached sha must be synchronized
	mu        sync.Mutex
	scriptSha string
}

func (r *ClientImpl) NewScript(script string) Script {
	rs := &ScriptImpl{
		client:    r,
		script:    script,
		scriptSha: "",
	}

	return rs
}

func (rs *ScriptImpl) sha() string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.scriptSha
}

func (rs *ScriptImpl) setSha(sha string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.scriptSha = sha
}

func (rs *ScriptImpl) Run(keys []string, args ...interface{}) (interface{}, error) {
	conn, err := rs.client.get()
	if err != nil {
		return "", err
	}

	argsarray, err := convertToStringArray(args)
	if err != nil {
		rs.client.put(conn)
		return "", err
	}

	sha := rs.sha()

	params := []string{"EVALSHA", sha}
	params = append(params, fmt.Sprintf("%d", len(keys)))
	params = append(params, keys...)
	params = append(params, argsarray...)

	if sha != "" {
		res, err := sendCommand(conn, rs.client.connectionTimeout, params...)
		if err != nil {
			// the connection is broken; discard it instead of repooling
			conn.Close()
			return "", err
		}
		rs.client.put(conn)
		if res.Success == RESP_SUCCESS_WITH_RESULT {
			return res.Result, nil
		}
		if res.Success == RESP_SUCCESS_WITH_RESULTS {
			return res.Results, nil
		}
		if res.Success == RESP_FAIL || strings.HasPrefix(res.Result.(string), "NOSCRIPT") {
			return "", fmt.Errorf("not able to run the script: %s", res.Result)
		} else {
			return "", fmt.Errorf("not able toget script result: %d", res.Success)
		}
	}

	// the script was not present, let's load it and run it
	res, err := sendCommand(conn, rs.client.connectionTimeout, "SCRIPT", "LOAD", rs.script)
	if err != nil {
		// the connection is broken; discard it instead of repooling
		conn.Close()
		return "", err
	}
	// sha
	if len(res.Result.(string)) == 40 {
		sha = res.Result.(string)
		rs.setSha(sha)
	} else {
		rs.client.put(conn)
		return "", fmt.Errorf("not able to load script: %s", res.Result)
	}

	params = []string{"EVALSHA", sha}
	params = append(params, fmt.Sprintf("%d", len(keys)))
	params = append(params, keys...)
	params = append(params, argsarray...)

	// run the script
	res, err = sendCommand(conn, rs.client.connectionTimeout, params...)
	if err != nil {
		// the connection is broken; discard it instead of repooling
		conn.Close()
		return "", err
	}
	rs.client.put(conn)
	if res.Success == RESP_SUCCESS_WITH_RESULT {
		return res.Result, nil
	}
	if res.Success == RESP_SUCCESS_WITH_RESULTS {
		return res.Results, nil
	}
	if res.Success == RESP_FAIL || strings.HasPrefix(res.Result.(string), "NOSCRIPT") {
		return "", fmt.Errorf("not able to run the script: %s", res.Result)
	} else {
		return "", fmt.Errorf("not able toget script result: %d", res.Success)
	}
}

func convertToStringArray(args ...interface{}) ([]string, error) {
	// Initialize a slice to hold the string values
	result := make([]string, len(args))

	// Loop through the interface slice and convert each element to a string
	for i, arg := range args {
		switch v := arg.(type) {
		case string:
			result[i] = v
		default:
			// Convert non-string types to string using fmt.Sprintf
			result[i] = fmt.Sprintf("%v", arg)
		}
	}

	return result, nil
}
