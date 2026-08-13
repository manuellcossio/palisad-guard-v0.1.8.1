package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Port       string
	APIURL     string
	MeshURL    string
	PolicyPath string
	AgentID    string
}

type ToolInvocation struct {
	Tool      string                 `json:"tool"`
	Args      map[string]interface{} `json:"args"`
	SessionID string                 `json:"session_id"`
	AgentID   string                 `json:"agent_id,omitempty"`
}

type EvaluationResult struct {
	Action        string   `json:"action"`
	Allowed       bool     `json:"allowed"`
	Reason        string   `json:"reason"`
	MatchedRules  []string `json:"matched_rules"`
	MatchedShards []string `json:"matched_shards"`
	RiskScore     float64  `json:"risk_score"`
	Severity      string   `json:"severity"`
	NewShard      *Shard   `json:"new_shard,omitempty"`
}

type Shard struct {
	ID         string         `json:"id"`
	Version    int            `json:"version"`
	Type       string         `json:"type"`
	Signature  ShardSignature `json:"signature"`
	Severity   string         `json:"severity"`
	Confidence float64        `json:"confidence"`
	Metadata   ShardMetadata  `json:"metadata"`
}

type ShardSignature struct {
	Pattern    string   `json:"pattern,omitempty"`
	Hash       string   `json:"hash,omitempty"`
	Indicators []string `json:"indicators"`
	Tool       string   `json:"tool,omitempty"`
}

type ShardMetadata struct {
	Source     string  `json:"source"`
	SourceID   string  `json:"source_id,omitempty"`
	CreatedAt  string  `json:"created_at"`
	TTLSeconds int     `json:"ttl_seconds"`
	Reputation float64 `json:"reputation,omitempty"`
}

type PolicyPack struct {
	Version       string       `yaml:"version"`
	DefaultAction string       `yaml:"default_action"`
	Rules         []PolicyRule `yaml:"rules"`
}

type PolicyRule struct {
	ID           string                 `yaml:"id"`
	Description  string                 `yaml:"description,omitempty"`
	Match        map[string]interface{} `yaml:"match"`
	Action       string                 `yaml:"action"`
	Severity     string                 `yaml:"severity"`
	ShardOnMatch bool                   `yaml:"shard_on_match,omitempty"`
}

type SessionState struct {
	ID              string  `json:"id"`
	RiskScore       float64 `json:"risk_score"`
	InvocationCount int     `json:"invocation_count"`
	BlockedCount    int     `json:"blocked_count"`
}

type AuditEvent struct {
	ID            string                 `json:"id"`
	Timestamp     string                 `json:"timestamp"`
	SessionID     string                 `json:"session_id"`
	AgentID       string                 `json:"agent_id"`
	Tool          string                 `json:"tool"`
	Args          map[string]interface{} `json:"args"`
	Action        string                 `json:"action"`
	Allowed       bool                   `json:"allowed"`
	Reason        string                 `json:"reason"`
	RiskScore     float64                `json:"risk_score"`
	MatchedRules  []string               `json:"matched_rules"`
	MatchedShards []string               `json:"matched_shards"`
	Severity      string                 `json:"severity"`
}

type Agent struct {
	config   Config
	policy   PolicyPack
	shards   map[string]Shard
	sessions map[string]*SessionState
	mu       sync.RWMutex
	client   *http.Client
}

func loadConfig() Config {
	return Config{
		Port:       envOr("GUARD_AGENT_PORT", "9090"),
		APIURL:     envOr("GUARD_API_URL", "http://localhost:8080"),
		MeshURL:    envOr("GUARD_MESH_URL", "http://localhost:8081"),
		PolicyPath: envOr("GUARD_POLICY_PATH", "../../policies/default/agent-security.yaml"),
		AgentID:    envOr("GUARD_AGENT_ID", fmt.Sprintf("agent_%d", time.Now().Unix())),
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func NewAgent(config Config) (*Agent, error) {
	a := &Agent{
		config:   config,
		shards:   make(map[string]Shard),
		sessions: make(map[string]*SessionState),
		client:   &http.Client{Timeout: 5 * time.Second},
	}

	if err := a.loadPolicy(); err != nil {
		log.Printf("Warning: could not load local policy: %v", err)
		a.policy = PolicyPack{Version: "1", DefaultAction: "deny", Rules: []PolicyRule{}}
	}

	go a.syncFromAPI()
	go a.registerAgent()

	return a, nil
}

func (a *Agent) loadPolicy() error {
	data, err := os.ReadFile(a.config.PolicyPath)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, &a.policy)
}

func (a *Agent) syncFromAPI() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	a.pullPolicy()
	a.pullShards()

	for range ticker.C {
		a.pullPolicy()
		a.pullShards()
	}
}

func (a *Agent) pullPolicy() {
	resp, err := a.client.Get(a.config.APIURL + "/api/v1/policies/active")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var policy PolicyPack
	if err := json.NewDecoder(resp.Body).Decode(&policy); err != nil {
		return
	}

	a.mu.Lock()
	a.policy = policy
	a.mu.Unlock()
}

func (a *Agent) pullShards() {
	resp, err := a.client.Get(a.config.APIURL + "/api/v1/shards")
	if err != nil {
		return
	}
	defer resp.Body.Close()

	var shards []Shard
	if err := json.NewDecoder(resp.Body).Decode(&shards); err != nil {
		return
	}

	a.mu.Lock()
	for _, s := range shards {
		a.shards[s.ID] = s
	}
	a.mu.Unlock()
}

func (a *Agent) registerAgent() {
	body, _ := json.Marshal(map[string]string{
		"agent_id": a.config.AgentID,
		"version":  "0.1.8.1",
	})
	a.client.Post(a.config.APIURL+"/api/v1/agents/register", "application/json", bytes.NewReader(body))
}

func (a *Agent) evaluate(inv ToolInvocation) EvaluationResult {
	a.mu.Lock()
	defer a.mu.Unlock()

	session := a.getOrCreateSession(inv.SessionID)
	session.InvocationCount++

	if session.RiskScore >= 0.8 {
		session.BlockedCount++
		return EvaluationResult{
			Action: "deny", Allowed: false,
			Reason:    fmt.Sprintf("Session risk score %.2f exceeds block threshold", session.RiskScore),
			RiskScore: session.RiskScore, Severity: "critical",
		}
	}

	for id, shard := range a.shards {
		if a.matchShard(shard, inv) {
			session.BlockedCount++
			session.RiskScore = a.updateRisk(session, "deny", shard.Severity)
			return EvaluationResult{
				Action: "deny", Allowed: false,
				Reason: fmt.Sprintf("Matched threat shard: %s (%s)", id, shard.Type),
				MatchedShards: []string{id}, RiskScore: session.RiskScore,
				Severity: shard.Severity,
			}
		}
	}

	var matchedRules []string
	var denyRule, allowRule *PolicyRule

	for i, rule := range a.policy.Rules {
		if a.matchRule(rule, inv) {
			matchedRules = append(matchedRules, rule.ID)
			if rule.Action == "deny" {
				denyRule = &a.policy.Rules[i]
			} else if rule.Action == "allow" {
				allowRule = &a.policy.Rules[i]
			}
		}
	}

	action := a.policy.DefaultAction
	severity := "low"
	if denyRule != nil {
		action = "deny"
		severity = denyRule.Severity
	} else if allowRule != nil {
		action = "allow"
		severity = allowRule.Severity
	}

	allowed := action == "allow"
	session.RiskScore = a.updateRisk(session, action, severity)
	if !allowed {
		session.BlockedCount++
	}

	reason := "Allowed by default policy"
	if !allowed && denyRule != nil {
		reason = fmt.Sprintf("Blocked by rule: %s — %s", denyRule.ID, denyRule.Description)
	} else if allowed && len(matchedRules) > 0 {
		reason = fmt.Sprintf("Allowed by rule: %s", matchedRules[0])
	} else if !allowed {
		reason = "Blocked by default policy (deny)"
	}

	result := EvaluationResult{
		Action: action, Allowed: allowed, Reason: reason,
		MatchedRules: matchedRules, RiskScore: session.RiskScore, Severity: severity,
	}

	if !allowed && denyRule != nil && denyRule.ShardOnMatch {
		shard := a.createShard(inv, severity)
		a.shards[shard.ID] = shard
		result.NewShard = &shard
		go a.publishShard(shard)
	}

	return result
}

func (a *Agent) getOrCreateSession(id string) *SessionState {
	if s, ok := a.sessions[id]; ok {
		return s
	}
	s := &SessionState{ID: id}
	a.sessions[id] = s
	return s
}

func (a *Agent) updateRisk(session *SessionState, action, severity string) float64 {
	multipliers := map[string]float64{"low": 0.05, "medium": 0.1, "high": 0.2, "critical": 0.4}
	inc := multipliers[severity]
	if action == "deny" {
		session.RiskScore += inc
	}
	if session.RiskScore > 1.0 {
		session.RiskScore = 1.0
	}
	return session.RiskScore
}

func (a *Agent) matchRule(rule PolicyRule, inv ToolInvocation) bool {
	match := rule.Match

	if toolCrit, ok := match["tool"]; ok {
		if !a.matchTool(toolCrit, inv.Tool) {
			return false
		}
	}

	if argsCrit, ok := match["args"].(map[string]interface{}); ok {
		if !a.matchArgs(argsCrit, inv) {
			return false
		}
	}

	return true
}

func (a *Agent) matchTool(criteria interface{}, tool string) bool {
	switch c := criteria.(type) {
	case string:
		return c == tool
	case map[string]interface{}:
		if oneOf, ok := c["one_of"].([]interface{}); ok {
			for _, v := range oneOf {
				if s, ok := v.(string); ok && s == tool {
					return true
				}
			}
			return false
		}
	}
	return false
}

func (a *Agent) matchArgs(criteria map[string]interface{}, inv ToolInvocation) bool {
	for key, matcher := range criteria {
		if key == "_any" {
			if m, ok := matcher.(map[string]interface{}); ok {
				if pattern, ok := m["pattern"].(string); ok {
					re, err := regexp.Compile("(?i)" + pattern)
					if err != nil {
						return false
					}
					argsJSON, _ := json.Marshal(inv.Args)
					if !re.MatchString(string(argsJSON)) {
						return false
					}
				}
			}
			continue
		}

		value, exists := inv.Args[key]
		if !exists {
			return false
		}

		if m, ok := matcher.(map[string]interface{}); ok {
			if pattern, ok := m["pattern"].(string); ok {
				re, err := regexp.Compile("(?i)" + pattern)
				if err != nil {
					return false
				}
				if !re.MatchString(fmt.Sprintf("%v", value)) {
					return false
				}
			}
		}
	}
	return true
}

func (a *Agent) matchShard(shard Shard, inv ToolInvocation) bool {
	if shard.Signature.Tool != "" && shard.Signature.Tool != inv.Tool {
		return false
	}
	if shard.Signature.Pattern != "" {
		re, err := regexp.Compile("(?i)" + shard.Signature.Pattern)
		if err == nil {
			argsJSON, _ := json.Marshal(inv.Args)
			if re.MatchString(string(argsJSON)) || re.MatchString(inv.Tool) {
				return true
			}
		}
	}
	return false
}

func (a *Agent) createShard(inv ToolInvocation, severity string) Shard {
	content, _ := json.Marshal(map[string]interface{}{"tool": inv.Tool, "args": inv.Args})
	id := fmt.Sprintf("shard_%x", content[:min(8, len(content))])

	return Shard{
		ID: id, Version: 1, Type: "tool_abuse",
		Signature: ShardSignature{
			Pattern: inv.Tool, Indicators: []string{inv.Tool}, Tool: inv.Tool,
		},
		Severity: severity, Confidence: 0.85,
		Metadata: ShardMetadata{
			Source: "local_detection", CreatedAt: time.Now().UTC().Format(time.RFC3339),
			TTLSeconds: 86400, Reputation: 0.5,
		},
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (a *Agent) publishShard(shard Shard) {
	body, _ := json.Marshal(shard)
	a.client.Post(a.config.MeshURL+"/mesh/v1/publish", "application/json", bytes.NewReader(body))
}

func (a *Agent) emitAudit(inv ToolInvocation, result EvaluationResult) {
	event := AuditEvent{
		ID:        fmt.Sprintf("evt_%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		SessionID: inv.SessionID, AgentID: a.config.AgentID,
		Tool: inv.Tool, Args: inv.Args,
		Action: result.Action, Allowed: result.Allowed, Reason: result.Reason,
		RiskScore: result.RiskScore, MatchedRules: result.MatchedRules,
		MatchedShards: result.MatchedShards, Severity: result.Severity,
	}
	body, _ := json.Marshal(event)
	go a.client.Post(a.config.APIURL+"/api/v1/events", "application/json", bytes.NewReader(body))
}

func (a *Agent) handleInvoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var inv ToolInvocation
	if err := json.NewDecoder(r.Body).Decode(&inv); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if inv.SessionID == "" {
		inv.SessionID = "default"
	}

	result := a.evaluate(inv)
	a.emitAudit(inv, result)

	w.Header().Set("Content-Type", "application/json")
	if !result.Allowed {
		w.WriteHeader(http.StatusForbidden)
	}
	json.NewEncoder(w).Encode(result)
}

func (a *Agent) handleHealth(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status": "ok", "service": "palisad-guard-agent",
		"agent_id": a.config.AgentID, "shards": len(a.shards),
		"sessions": len(a.sessions), "rules": len(a.policy.Rules),
	})
}

func (a *Agent) handleSession(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len("/v1/session/"):]
	a.mu.RLock()
	session, ok := a.sessions[id]
	a.mu.RUnlock()
	if !ok {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(session)
}

func (a *Agent) handleShards(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	shards := make([]Shard, 0, len(a.shards))
	for _, s := range a.shards {
		shards = append(shards, s)
	}
	json.NewEncoder(w).Encode(shards)
}

func main() {
	config := loadConfig()
	agent, err := NewAgent(config)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/invoke", agent.handleInvoke)
	mux.HandleFunc("/v1/health", agent.handleHealth)
	mux.HandleFunc("/v1/shards", agent.handleShards)
	mux.HandleFunc("/v1/session/", agent.handleSession)

	log.Printf("Palisad Guard Agent [%s] listening on :%s", config.AgentID, config.Port)
	log.Fatal(http.ListenAndServe(":"+config.Port, mux))
}
