package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"context"
	"path/filepath"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/autonomous-fusion/gateway/internal/audit"
	"github.com/autonomous-fusion/gateway/internal/auth"
	"github.com/autonomous-fusion/gateway/internal/policy"
	"github.com/autonomous-fusion/gateway/internal/sanitizer"
	"github.com/autonomous-fusion/gateway/internal/tokenmap"
)

// setupTestProxy creates a Proxy pointed at a mock Anthropic server.
func setupTestProxy(t *testing.T, handler http.HandlerFunc) *Proxy {
	t.Helper()
	mock := httptest.NewServer(handler)
	t.Cleanup(mock.Close)

	mr := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	store := tokenmap.NewSessionStore(redisClient, 30*time.Minute)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	san := sanitizer.New(logger)
	auditor := audit.NewLogger(logger, 100)

	p, err := New(mock.URL, "test-api-key", san, store, nil, nil, auditor, logger)
	if err != nil {
		t.Fatalf("failed to create proxy: %v", err)
	}
	return p
}

// anthropicResponse builds a minimal Anthropic Messages API JSON response.
func anthropicResponse(text string) string {
	resp := map[string]interface{}{
		"id":   "msg_test123",
		"type": "message",
		"role": "assistant",
		"content": []map[string]interface{}{
			{"type": "text", "text": text},
		},
		"model":         "claude-sonnet-4-20250514",
		"stop_reason":   "end_turn",
		"stop_sequence":  nil,
		"usage":         map[string]int{"input_tokens": 10, "output_tokens": 20},
	}
	b, _ := json.Marshal(resp)
	return string(b)
}

// doRequest sends a request through the proxy and returns the recorder.
func doRequest(t *testing.T, p *Proxy, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	return w
}

// doRequestWithUser sends a request with an authenticated user context.
func doRequestWithUser(t *testing.T, p *Proxy, method, path, body, userID, role string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	user := &auth.User{ID: userID, Role: role}
	ctx := context.WithValue(req.Context(), auth.UserContextKey, user)
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	return w
}

// ---------------------------------------------------------------------------
// Route checks
// ---------------------------------------------------------------------------

func TestServeHTTP_RouteCheck_RejectsGET(t *testing.T) {
	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach upstream")
	})

	w := doRequest(t, p, http.MethodGet, "/v1/messages", "")
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

func TestServeHTTP_RouteCheck_RejectsWrongPath(t *testing.T) {
	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach upstream")
	})

	w := doRequest(t, p, http.MethodPost, "/v1/completions", `{"messages":[]}`)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// Invalid JSON
// ---------------------------------------------------------------------------

func TestServeHTTP_InvalidJSON(t *testing.T) {
	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach upstream")
	})

	w := doRequest(t, p, http.MethodPost, "/v1/messages", `{broken json`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}

	var errResp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &errResp)
	if errResp["type"] != "error" {
		t.Errorf("expected error type in response, got %v", errResp)
	}
}

func TestServeHTTP_MissingMessages(t *testing.T) {
	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach upstream")
	})

	w := doRequest(t, p, http.MethodPost, "/v1/messages", `{"model":"claude-sonnet-4-20250514"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// Simple string content — sanitize SSN
// ---------------------------------------------------------------------------

func TestServeHTTP_SimpleStringContent(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		// Capture what the proxy sent upstream
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)

		// Verify headers
		if r.Header.Get("x-api-key") != "test-api-key" {
			t.Errorf("expected x-api-key header, got %q", r.Header.Get("x-api-key"))
		}
		if r.Header.Get("anthropic-version") != "2023-06-01" {
			t.Errorf("expected anthropic-version header")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("Your SSN has been noted.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "My SSN is 123-45-6789"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// Verify the SSN was masked in the upstream request
	var msgs []map[string]json.RawMessage
	json.Unmarshal(receivedBody["messages"], &msgs)
	var content string
	json.Unmarshal(msgs[0]["content"], &content)

	if strings.Contains(content, "123-45-6789") {
		t.Error("SSN should have been masked in upstream request")
	}
	if !strings.Contains(content, "[MASKED:ssn:") {
		t.Errorf("expected [MASKED:ssn:...] token in upstream content, got %q", content)
	}
}

// ---------------------------------------------------------------------------
// Content block array — sanitize text, preserve image
// ---------------------------------------------------------------------------

func TestServeHTTP_ContentBlockArray(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("Processed.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{
				"role": "user",
				"content": [
					{"type": "text", "text": "My email is admin@corp.com"},
					{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "abc123"}}
				]
			}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Parse what was sent upstream
	var msgs []map[string]json.RawMessage
	json.Unmarshal(receivedBody["messages"], &msgs)

	var blocks []map[string]json.RawMessage
	json.Unmarshal(msgs[0]["content"], &blocks)

	// Text block should be sanitized
	var text string
	json.Unmarshal(blocks[0]["text"], &text)
	if strings.Contains(text, "admin@corp.com") {
		t.Error("email should have been masked in text block")
	}

	// Image block should be preserved
	var imgType string
	json.Unmarshal(blocks[1]["type"], &imgType)
	if imgType != "image" {
		t.Errorf("image block type should be preserved, got %q", imgType)
	}
	if _, ok := blocks[1]["source"]; !ok {
		t.Error("image block source should be preserved")
	}
}

// ---------------------------------------------------------------------------
// System field sanitized
// ---------------------------------------------------------------------------

func TestServeHTTP_SystemFieldSanitized(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("OK")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"system": "You are a helper. Contact admin@internal.com for support.",
		"messages": [
			{"role": "user", "content": "Hello"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var system string
	json.Unmarshal(receivedBody["system"], &system)
	if strings.Contains(system, "admin@internal.com") {
		t.Error("email in system field should have been masked")
	}
}

// ---------------------------------------------------------------------------
// Response remapping — token in response replaced with original
// ---------------------------------------------------------------------------

func TestServeHTTP_ResponseRemapping(t *testing.T) {
	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		// Read the request to find what token the SSN was mapped to
		body, _ := io.ReadAll(r.Body)
		var reqMap map[string]json.RawMessage
		json.Unmarshal(body, &reqMap)
		var msgs []map[string]json.RawMessage
		json.Unmarshal(reqMap["messages"], &msgs)
		var content string
		json.Unmarshal(msgs[0]["content"], &content)

		// Echo the sanitized content back (simulates Claude echoing the token)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("I see you shared " + content)))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "My SSN is 123-45-6789"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// The response should have the original SSN restored
	var resp map[string]json.RawMessage
	json.Unmarshal(w.Body.Bytes(), &resp)
	var blocks []map[string]json.RawMessage
	json.Unmarshal(resp["content"], &blocks)
	var text string
	json.Unmarshal(blocks[0]["text"], &text)

	if !strings.Contains(text, "123-45-6789") {
		t.Errorf("expected original SSN restored in response, got %q", text)
	}
	if strings.Contains(text, "TK_") {
		t.Errorf("tokens should not appear in response, got %q", text)
	}
}

// ---------------------------------------------------------------------------
// Preserves non-content fields
// ---------------------------------------------------------------------------

func TestServeHTTP_PreservesNonContentFields(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("OK")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 2048,
		"temperature": 0.7,
		"stop_sequences": ["\n\n"],
		"messages": [
			{"role": "user", "content": "Hello"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Verify model preserved
	var model string
	json.Unmarshal(receivedBody["model"], &model)
	if model != "claude-sonnet-4-20250514" {
		t.Errorf("model should be preserved, got %q", model)
	}

	// Verify max_tokens preserved
	var maxTokens int
	json.Unmarshal(receivedBody["max_tokens"], &maxTokens)
	if maxTokens != 2048 {
		t.Errorf("max_tokens should be 2048, got %d", maxTokens)
	}

	// Verify temperature preserved
	var temp float64
	json.Unmarshal(receivedBody["temperature"], &temp)
	if temp != 0.7 {
		t.Errorf("temperature should be 0.7, got %f", temp)
	}

	// Verify stop_sequences preserved
	if _, ok := receivedBody["stop_sequences"]; !ok {
		t.Error("stop_sequences should be preserved")
	}
}

// ---------------------------------------------------------------------------
// Anthropic error passthrough
// ---------------------------------------------------------------------------

func TestServeHTTP_AnthropicErrorPassthrough(t *testing.T) {
	errorBody := `{"type":"error","error":{"type":"invalid_request_error","message":"max_tokens: must be positive"}}`

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		w.Write([]byte(errorBody))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": -1,
		"messages": [{"role": "user", "content": "Hello"}]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != 400 {
		t.Errorf("expected 400 passthrough, got %d", w.Code)
	}

	// Error body should be passed through unchanged
	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	if resp["type"] != "error" {
		t.Errorf("expected error response passed through, got %v", resp)
	}
}

// ---------------------------------------------------------------------------
// Anthropic timeout
// ---------------------------------------------------------------------------

func TestServeHTTP_AnthropicTimeout(t *testing.T) {
	// Create a proxy with a very short timeout
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Second) // hang
	}))
	t.Cleanup(mock.Close)

	mr := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	store := tokenmap.NewSessionStore(redisClient, 30*time.Minute)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	san := sanitizer.New(logger)
	auditor := audit.NewLogger(logger, 100)

	p, _ := New(mock.URL, "test-api-key", san, store, nil, nil, auditor, logger)
	// Override with short timeout
	p.client = &http.Client{Timeout: 100 * time.Millisecond}

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [{"role": "user", "content": "Hello"}]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusGatewayTimeout {
		t.Errorf("expected 504 for timeout, got %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// Clean prompt — no masking
// ---------------------------------------------------------------------------

func TestServeHTTP_CleanPromptNoMasking(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("GL journals are posted monthly.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "How do I post a GL journal in Oracle Fusion?"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Content should be unchanged
	var msgs []map[string]json.RawMessage
	json.Unmarshal(receivedBody["messages"], &msgs)
	var content string
	json.Unmarshal(msgs[0]["content"], &content)

	if content != "How do I post a GL journal in Oracle Fusion?" {
		t.Errorf("clean content should be unchanged, got %q", content)
	}
}

// ---------------------------------------------------------------------------
// Multi-turn conversation
// ---------------------------------------------------------------------------

func TestServeHTTP_MultiTurnConversation(t *testing.T) {
	var receivedBody map[string]json.RawMessage

	p := setupTestProxy(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &receivedBody)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("I can help with that invoice.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "Look up invoice 300000012345678"},
			{"role": "assistant", "content": "I found the invoice."},
			{"role": "user", "content": "The contact email is ap-clerk@acme.com, please update it"}
		]
	}`

	w := doRequest(t, p, http.MethodPost, "/v1/messages", reqBody)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var msgs []map[string]json.RawMessage
	json.Unmarshal(receivedBody["messages"], &msgs)

	// First message — Oracle Object ID should be masked
	var content0 string
	json.Unmarshal(msgs[0]["content"], &content0)
	if strings.Contains(content0, "300000012345678") {
		t.Error("Oracle object ID should be masked in first message")
	}

	// Third message — email should be masked
	var content2 string
	json.Unmarshal(msgs[2]["content"], &content2)
	if strings.Contains(content2, "ap-clerk@acme.com") {
		t.Error("email should be masked in third message")
	}
}

// ---------------------------------------------------------------------------
// Policy integration — setupTestProxyWithPolicy helper
// ---------------------------------------------------------------------------

func setupTestProxyWithPolicy(t *testing.T, handler http.HandlerFunc) *Proxy {
	t.Helper()
	mock := httptest.NewServer(handler)
	t.Cleanup(mock.Close)

	mr := miniredis.RunT(t)
	redisClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	store := tokenmap.NewSessionStore(redisClient, 30*time.Minute)

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	san := sanitizer.New(logger)
	auditor := audit.NewLogger(logger, 100)

	policiesDir := filepath.Join("..", "..", "policies")
	pe, err := policy.NewEngine(policiesDir, logger)
	if err != nil {
		t.Fatalf("failed to create policy engine: %v", err)
	}

	p, err := New(mock.URL, "test-api-key", san, store, pe, nil, auditor, logger)
	if err != nil {
		t.Fatalf("failed to create proxy: %v", err)
	}
	return p
}

// ---------------------------------------------------------------------------
// Policy: prod credentials now sanitize-and-forward (warn, not block)
// ---------------------------------------------------------------------------

func TestServeHTTP_PolicyWarnProdCredentials(t *testing.T) {
	p := setupTestProxyWithPolicy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("Migration guide for production databases.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "Connect to prod.database.example.com and run the migration"}
		]
	}`

	w := doRequestWithUser(t, p, http.MethodPost, "/v1/messages", reqBody, "test-user", "developer")
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (sanitize-and-forward), got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Policy: over PII limit (>500) blocked with 403
// ---------------------------------------------------------------------------

func TestServeHTTP_PolicyDenyExcessivePII(t *testing.T) {
	p := setupTestProxyWithPolicy(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach upstream when policy denies")
	})

	// 501 distinct SSNs in one prompt should trigger max_pii_per_request (limit=500)
	ssns := make([]string, 0, 501)
	for i := 0; i < 501; i++ {
		ssns = append(ssns, fmt.Sprintf("%03d-%02d-%04d", 100+i/90, 10+i%90, 1000+i))
	}
	reqBody := fmt.Sprintf(`{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "Process SSNs %s"}
		]
	}`, strings.Join(ssns, ", "))

	w := doRequestWithUser(t, p, http.MethodPost, "/v1/messages", reqBody, "test-user", "developer")
	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Policy: clean prompt passes policy
// ---------------------------------------------------------------------------

func TestServeHTTP_PolicyAllowCleanPrompt(t *testing.T) {
	p := setupTestProxyWithPolicy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("GL journals are posted monthly.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "How do I post a GL journal in Oracle Fusion?"}
		]
	}`

	w := doRequestWithUser(t, p, http.MethodPost, "/v1/messages", reqBody, "test-user", "developer")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Policy: security review now sanitize-and-forward (warn, not block)
// ---------------------------------------------------------------------------

func TestServeHTTP_PolicyWarnSecurityReview(t *testing.T) {
	p := setupTestProxyWithPolicy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(anthropicResponse("GRANT statement explained.")))
	})

	reqBody := `{
		"model": "claude-sonnet-4-20250514",
		"max_tokens": 1024,
		"messages": [
			{"role": "user", "content": "GRANT select privilege on invoices table to the new hire"}
		]
	}`

	w := doRequestWithUser(t, p, http.MethodPost, "/v1/messages", reqBody, "test-user", "developer")
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 (sanitize-and-forward), got %d: %s", w.Code, w.Body.String())
	}
}
