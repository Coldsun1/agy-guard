package classifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// OllamaClassifier provides a zero-cost offline fallback using local Ollama HTTP API.
type OllamaClassifier struct {
	BaseURL string
	Model   string
	client  *http.Client
}

func NewOllamaClassifier(baseURL, model string) *OllamaClassifier {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	if model == "" {
		model = "qwen2.5:7b"
	}
	return &OllamaClassifier{
		BaseURL: baseURL,
		Model:   model,
		client:  &http.Client{Timeout: 12 * time.Second},
	}
}

func (o *OllamaClassifier) Health() string {
	return fmt.Sprintf("ollama (%s @ %s)", o.Model, o.BaseURL)
}

func (o *OllamaClassifier) Close() {}

func (o *OllamaClassifier) Classify(ctx context.Context, req Request) (Verdict, error) {
	body := map[string]interface{}{
		"model":  o.Model,
		"stream": false,
		"format": "json",
		"messages": []map[string]string{
			{"role": "system", "content": BaseSystemPrompt},
			{"role": "user", "content": BuildUserPrompt(req)},
		},
	}
	raw, _ := json.Marshal(body)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, o.BaseURL+"/api/chat", bytes.NewReader(raw))
	if err != nil {
		return Verdict{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := o.client.Do(httpReq)
	if err != nil {
		return Verdict{}, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return Verdict{}, err
	}
	if resp.StatusCode != 200 {
		return Verdict{}, fmt.Errorf("ollama status %d: %s", resp.StatusCode, string(respBytes))
	}
	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return Verdict{}, err
	}
	return ParseVerdictJSON(parsed.Message.Content, "ollama:"+o.Model)
}
