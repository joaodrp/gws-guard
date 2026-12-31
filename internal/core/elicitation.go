package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const mcpElicitationProtocolVersion = "2026-07-28"

// ElicitationPrompt holds a server-driven Google Workspace MCP form-elicitation challenge.
type ElicitationPrompt struct {
	Tool     string
	Message  string
	Question string
	Values   []string
	Labels   []string
}

// ElicitationPromptFunc displays Google's approval challenge to a human and returns
// the chosen enum value (and accepted=true), or accepted=false if the user declined/canceled.
type ElicitationPromptFunc func(ElicitationPrompt) (choice string, accepted bool, err error)

// CallToolWithElicitation invokes a Google Workspace MCP tool on /mcp/v1 using the
// stateless 2026-07-28 form-elicitation protocol. It NEVER auto-accepts; every
// input_required challenge is handed to promptFn for explicit human decision.
func CallToolWithElicitation(
	ctx context.Context,
	httpClient *http.Client,
	endpoint string,
	clientVersion string,
	toolName string,
	args map[string]any,
	promptFn ElicitationPromptFunc,
) (map[string]any, bool, error) {
	if args == nil {
		args = map[string]any{}
	}
	if promptFn == nil {
		return nil, false, errors.New("interactive approval prompt function is required")
	}

	var reqState string
	var inputResponses map[string]any
	prompted := false

	for attempt := int64(1); attempt <= 4; attempt++ {
		resObj, err := postMCPToolCall(ctx, httpClient, endpoint, clientVersion, attempt, toolName, args, reqState, inputResponses)
		if err != nil {
			return nil, prompted, err
		}

		if rt, _ := resObj["resultType"].(string); rt == "input_required" {
			prompted = true
			p, state, perr := parseElicitationChallenge(toolName, resObj)
			if perr != nil {
				return nil, prompted, perr
			}
			choice, accepted, uerr := promptFn(p)
			if uerr != nil {
				return nil, prompted, uerr
			}
			reqState = state
			if !accepted {
				inputResponses = map[string]any{
					"approval_choice": map[string]any{"action": "decline"},
				}
			} else {
				inputResponses = map[string]any{
					"approval_choice": map[string]any{
						"action":  "accept",
						"content": map[string]any{"approval_choice": choice},
					},
				}
			}
			continue
		}

		if isErr, _ := resObj["isError"].(bool); isErr {
			msg := extractTextFromResult(resObj)
			if msg == "" {
				msg = "upstream tool returned error"
			}
			return nil, prompted, errors.New(msg)
		}

		payload, perr := extractJSONPayloadFromResult(resObj)
		if perr != nil {
			return nil, prompted, perr
		}
		return payload, prompted, nil
	}
	return nil, prompted, errors.New("exceeded maximum elicitation rounds")
}

const maxMCPResponseBytes = 4 * 1024 * 1024

func postMCPToolCall(
	ctx context.Context,
	httpClient *http.Client,
	endpoint string,
	clientVersion string,
	reqID int64,
	toolName string,
	args map[string]any,
	reqState string,
	inputResponses map[string]any,
) (map[string]any, error) {
	if args == nil {
		args = map[string]any{}
	}
	if clientVersion == "" {
		clientVersion = "0.1.0"
	}
	params := map[string]any{
		"name":      toolName,
		"arguments": args,
		"_meta": map[string]any{
			"io.modelcontextprotocol/protocolVersion": mcpElicitationProtocolVersion,
			"io.modelcontextprotocol/clientInfo": map[string]any{
				"name":    "gws-guard",
				"version": clientVersion,
			},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{
				"elicitation": map[string]any{"form": map[string]any{}},
			},
		},
	}
	if reqState != "" {
		params["requestState"] = reqState
		params["inputResponses"] = inputResponses
	}

	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      reqID,
		"method":  "tools/call",
		"params":  params,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpElicitationProtocolVersion)
	req.Header.Set("MCP-Method", "tools/call")
	req.Header.Set("MCP-Name", toolName)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxMCPResponseBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if len(rawBody) > maxMCPResponseBytes {
		return nil, errors.New("upstream MCP response exceeded maximum size")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream MCP returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawBody)))
	}

	rpcPayload, err := decodeMCPHTTPResponse(resp.Header.Get("Content-Type"), rawBody, reqID)
	if err != nil {
		return nil, err
	}
	if ver, _ := rpcPayload["jsonrpc"].(string); ver != "2.0" {
		return nil, errors.New("malformed MCP JSON-RPC response: invalid jsonrpc version")
	}
	if !matchesJSONRPCID(rpcPayload["id"], reqID) {
		return nil, errors.New("malformed MCP JSON-RPC response: mismatched request id")
	}
	if errObj, hasErr := rpcPayload["error"].(map[string]any); hasErr && errObj != nil {
		msg, _ := errObj["message"].(string)
		return nil, fmt.Errorf("upstream MCP error: %s", msg)
	}
	resObj, ok := rpcPayload["result"].(map[string]any)
	if !ok {
		return nil, errors.New("malformed MCP JSON-RPC response: missing result")
	}
	return resObj, nil
}

func matchesJSONRPCID(raw any, want int64) bool {
	switch v := raw.(type) {
	case float64:
		return int64(v) == want && float64(int64(v)) == v
	case int64:
		return v == want
	case json.Number:
		n, err := v.Int64()
		return err == nil && n == want
	default:
		return false
	}
}

func decodeMCPHTTPResponse(contentType string, raw []byte, wantID int64) (map[string]any, error) {
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64*1024), maxMCPResponseBytes)
		var dataLines []string
		var matched map[string]any
		flush := func() error {
			if len(dataLines) == 0 {
				return nil
			}
			payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
			dataLines = dataLines[:0]
			if payload == "" || payload == "[DONE]" {
				return nil
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(payload), &m); err != nil {
				return fmt.Errorf("parse MCP SSE JSON event: %w", err)
			}
			if _, hasID := m["id"]; hasID {
				if !matchesJSONRPCID(m["id"], wantID) {
					return nil
				}
				if matched != nil {
					return errors.New("ambiguous MCP SSE response: multiple matching JSON-RPC responses")
				}
				matched = m
			}
			return nil
		}
		for sc.Scan() {
			line := strings.TrimRight(sc.Text(), "\r")
			if line == "" {
				if err := flush(); err != nil {
					return nil, err
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read MCP SSE stream: %w", err)
		}
		if err := flush(); err != nil {
			return nil, err
		}
		if matched != nil {
			return matched, nil
		}
		return nil, errors.New("missing matching JSON-RPC response in MCP SSE stream")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse MCP JSON response: %w", err)
	}
	return m, nil
}

func parseElicitationChallenge(toolName string, resObj map[string]any) (ElicitationPrompt, string, error) {
	state, _ := resObj["requestState"].(string)
	if state == "" {
		return ElicitationPrompt{}, "", errors.New("input_required response missing requestState")
	}
	reqs, _ := resObj["inputRequests"].(map[string]any)
	ac, _ := reqs["approval_choice"].(map[string]any)
	params, _ := ac["params"].(map[string]any)
	msg, _ := params["message"].(string)
	schema, _ := params["requestedSchema"].(map[string]any)
	props, _ := schema["properties"].(map[string]any)
	field, _ := props["approval_choice"].(map[string]any)
	title, _ := field["title"].(string)

	rawEnum, _ := field["enum"].([]any)
	rawNames, _ := field["enumNames"].([]any)
	if len(rawEnum) == 0 {
		return ElicitationPrompt{}, "", errors.New("input_required response missing approval_choice enum options")
	}
	vals := make([]string, 0, len(rawEnum))
	labels := make([]string, 0, len(rawEnum))
	for i, v := range rawEnum {
		sv, _ := v.(string)
		if sv == "" {
			continue
		}
		vals = append(vals, sv)
		lbl := sv
		if i < len(rawNames) {
			if sn, ok := rawNames[i].(string); ok && sn != "" {
				lbl = sn
			}
		}
		labels = append(labels, lbl)
	}
	return ElicitationPrompt{
		Tool:     toolName,
		Message:  msg,
		Question: title,
		Values:   vals,
		Labels:   labels,
	}, state, nil
}

func extractTextFromResult(resObj map[string]any) string {
	arr, _ := resObj["content"].([]any)
	var parts []string
	for _, it := range arr {
		m, _ := it.(map[string]any)
		if t, _ := m["text"].(string); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

func extractJSONPayloadFromResult(resObj map[string]any) (map[string]any, error) {
	if rawSC, hasSC := resObj["structuredContent"]; hasSC && rawSC != nil {
		if sc, ok := rawSC.(map[string]any); ok {
			return sc, nil
		}
		return nil, errors.New("malformed MCP tool result: structuredContent is not an object")
	}
	arr, _ := resObj["content"].([]any)
	for _, it := range arr {
		m, _ := it.(map[string]any)
		txt, _ := m["text"].(string)
		if strings.TrimSpace(txt) == "" {
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(txt), &parsed); err != nil {
			return nil, fmt.Errorf("malformed MCP tool result JSON: %w", err)
		}
		return parsed, nil
	}
	return nil, errors.New("malformed MCP tool result: missing structuredContent or JSON text")
}
