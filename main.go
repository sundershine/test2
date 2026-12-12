// OpenSea Drop Minter — continuous polling через MCP (и опционально REST).
//
// МОДЕЛЬ:
//   Запускается за N мс ДО target_time, затем каждые poll_interval_ms
//   шлёт burst из burst_size параллельных запросов (каждый со СВОИМ ключом).
//   Первый OK voucher → cancel всех остальных → sign + broadcast.
//   Крутится до target_time + deadline_ms.
//
// Файлы:
//   config.yaml   — все параметры
//   keys.txt      — API ключи OpenSea
//   wallets.txt   — приваты (0x + 64 hex)
//
// Запуск:
//   go run main.go --config config.yaml

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	stdjson "encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tls_client "github.com/Noooste/azuretls-client"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	jsoniter "github.com/json-iterator/go"
	"golang.org/x/net/http2"
	"gopkg.in/yaml.v3"
)

// Zero-copy JSON — заменяет encoding/json для всех горячих путей (voucher parse).
// Совместим с stdlib API полностью, 2-5× быстрее на средних пейлоадах.
var json = jsoniter.ConfigFastest

// ─── КОНФИГ ─────────────────────────────────────────────────────────────

type Config struct {
	// ─── ЦЕЛЬ ───────────────────────────────────────────────────
	Slug         string `yaml:"slug"`
	TargetTimeMs int64  `yaml:"target_time_ms"` // UTC unix ms
	Quantity     int    `yaml:"quantity"`

	// ─── ЦЕПОЧКА ────────────────────────────────────────────────
	RPCURL          string   `yaml:"rpc_url"`           // legacy: один RPC (используется если rpc_urls пустой)
	RPCURLs         []string `yaml:"rpc_urls"`          // список RPC для fan-out broadcast'а, первый OK забирает
	RPCPrewarmCount int      `yaml:"rpc_prewarm_count"` // probe req per сессия per RPC для прогрева (default 2)
	RPCPoolSize     int      `yaml:"rpc_pool_size"`     // кол-во независимых azuretls сессий = кол-во реальных TCP коннектов на RPC (default auto: wallets/4, min 4, max 16)
	ChainID         int64    `yaml:"chain_id"`

	// ─── ФАЙЛЫ ──────────────────────────────────────────────────
	KeysFile    string `yaml:"keys_file"`
	WalletsFile string `yaml:"wallets_file"`
	LogFile     string `yaml:"log_file"`

	// ─── POLL МОДЕЛЬ ────────────────────────────────────────────
	Mode            string `yaml:"mode"`              // rest | mcp | gql | all (или комбо через +)
	BurstSize       int    `yaml:"burst_size"`        // DEPRECATED: fallback если rest/mcp/gql_burst не заданы
	RestBurst       int    `yaml:"rest_burst"`        // REST лейны на tick в polling
	McpBurst        int    `yaml:"mcp_burst"`         // MCP лейны на tick в polling
	GqlBurst        int    `yaml:"gql_burst"`         // GraphQL лейны на tick в polling
	PollIntervalMs  int    `yaml:"poll_interval_ms"`  // как часто тикаем
	PrefireOffsetMs int    `yaml:"prefire_offset_ms"` // старт за N мс до T0 (отрицательное)
	DeadlineMs      int    `yaml:"deadline_ms"`       // стоп через N мс ПОСЛЕ T0

	// ─── HTTP ───────────────────────────────────────────────────
	HTTPTimeoutMs       int `yaml:"http_timeout_ms"`
	MaxIdleConns        int `yaml:"max_idle_conns"`
	MaxIdleConnsPerHost int `yaml:"max_idle_conns_per_host"`
	IdleConnTimeoutSec  int `yaml:"idle_conn_timeout_sec"`
	HTTPPoolSize        int `yaml:"http_pool_size"` // кол-во независимых http.Client'ов для OS endpoints (= реальных TCP на host). Default: auto (wallets/4, min 4, max 16)
	RPCTimeoutMs        int `yaml:"rpc_timeout_ms"`

	// ─── TX ─────────────────────────────────────────────────────
	MaxFeeGwei  float64 `yaml:"max_fee_gwei"`
	TipGwei     float64 `yaml:"tip_gwei"`
	GasLimit    uint64  `yaml:"gas_limit"`
	MaxPriceEth float64 `yaml:"max_price_eth"` // 0 = выключено

	// ─── HYBRID MODE (pre-fetch + polling) ─────────────────────
	HybridMode        bool `yaml:"hybrid_mode"`         // true = новый orchestrator, false = legacy polling
	PrefetchLeadMs    int  `yaml:"prefetch_lead_ms"`    // старт prefetch'а за N мс до T0 (default 5000)
	PrefetchHoldMs    int  `yaml:"prefetch_hold_ms"`    // держим prefetch'и до T+N мс (default 2000)
	PrefetchRestLanes int  `yaml:"prefetch_rest_lanes"` // сколько параллельных REST prefetch lane'ов (default 1 = normal; 10 = hedge)
	PrefetchMcpLanes  int  `yaml:"prefetch_mcp_lanes"`  // сколько параллельных MCP prefetch lane'ов
	PrefetchGqlLanes  int  `yaml:"prefetch_gql_lanes"`  // сколько параллельных GQL prefetch lane'ов
	FallbackDelayMs   int  `yaml:"fallback_delay_ms"`   // старт burst polling'а если prefetch не успел по T+N мс (default 500)
	// Block guard removed — relies on target_time_ms accuracy + local NTP sync.

	// ─── PROXY (только для GraphQL lane) ───────────────────────
	ProxyFile string `yaml:"proxy_file"` // путь к файлу с проксями; пустой = без прокси

	// ─── DEBUG ──────────────────────────────────────────────────
	LogBodyChars int `yaml:"log_body_chars"`

	// runtime-only
	apiKeys  []string
	privKeys []string
}

// ─── ТИПЫ ОТВЕТОВ OS ────────────────────────────────────────────────────

type MintAction struct {
	To      common.Address
	Value   *big.Int
	Data    []byte
	Source  string        // "rest" или "mcp"
	KeyIdx  int           // индекс ключа которым достали
	TickIdx int           // номер tick'а
	Elapsed time.Duration // сколько занял запрос
}

type restMintResp struct {
	Transaction struct {
		To    string `json:"to"`
		Value string `json:"value"`
		Data  string `json:"data"`
	} `json:"transaction"`
}

type mcpToolResp struct {
	JSONRPC string `json:"jsonrpc"`
	Result  struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// ─── HTTP CLIENT ────────────────────────────────────────────────────────

// httpClient — для обратной совместимости (fetchGraphQL fallback если pool пуст).
// Реальная работа идёт через pickHTTPClient() → osClients pool.
var httpClient *http.Client

// osClients — пул независимых http.Client'ов на OpenSea endpoints.
// Каждый клиент держит СВОЙ http.Transport = свой connection pool.
// HTTP/2 мультиплексирует внутри одного Transport'а, но между разными
// Transport'ами коннекты независимы. Таким образом N клиентов = N реальных
// TCP+TLS к каждому OS хосту (api/mcp/gql.opensea.io).
//
// Round-robin через atomic counter без локов.
var (
	osClients   []*http.Client
	osClientIdx atomic.Uint64
)

func pickHTTPClient() *http.Client {
	if len(osClients) == 0 {
		return httpClient
	}
	n := osClientIdx.Add(1) - 1
	return osClients[n%uint64(len(osClients))]
}

// MCP session_id per API key. Заполняется при старте через initMCPSessions.
var mcpSessions sync.Map // apiKey → session_id

// Дампим ровно ОДИН первый success response каждого типа (rest/mcp) чтобы
// подтвердить что OS не менял shape.
var (
	firstRestDumped sync.Once
	firstMCPDumped  sync.Once
)

func initHTTPClient(cfg *Config) {
	// Размер pool'а: по аналогии с rpc_pool_size.
	// Default auto: wallets/4, min 4, max 16.
	poolSize := cfg.HTTPPoolSize
	if poolSize == 0 {
		poolSize = len(cfg.privKeys) / 4
		if poolSize < 4 {
			poolSize = 4
		}
		if poolSize > 16 {
			poolSize = 16
		}
	}

	buildTransport := func() *http.Transport {
		t := &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 4, // в рамках ОДНОГО клиента HTTP/2 всё равно мультиплексирует
			MaxConnsPerHost:     4,
			IdleConnTimeout:     time.Duration(cfg.IdleConnTimeoutSec) * time.Second,
			ForceAttemptHTTP2:   true,
			DisableCompression:  false,
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: time.Duration(cfg.HTTPTimeoutMs) * time.Millisecond,
		}
		_ = http2.ConfigureTransport(t)
		return t
	}

	osClients = make([]*http.Client, poolSize)
	for i := 0; i < poolSize; i++ {
		osClients[i] = &http.Client{
			Timeout:   time.Duration(cfg.HTTPTimeoutMs) * time.Millisecond,
			Transport: buildTransport(),
		}
	}

	// Legacy singleton: оставляем для fallback пути (пустой pool).
	httpClient = osClients[0]

	log.Printf("[http] OS client pool: %d independent http.Client's (= %d TCP per OS host)",
		poolSize, poolSize)
}

// prefetchDNS — заранее резолвим IP endpoint'ов OpenSea чтобы первые tick'и
// не ждали DNS lookup (~5-30мс на холодный старт).
func prefetchDNS() {
	hosts := []string{"mcp.opensea.io", "api.opensea.io", "gql.opensea.io"}
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			ips, err := net.LookupHost(host)
			if err != nil {
				log.Printf("[dns] %s fail: %v", host, err)
				return
			}
			log.Printf("[dns] %s → %v", host, ips)
		}(h)
	}
	wg.Wait()
}

// mcpInitialize — делает initialize на /mcp и возвращает session_id из header'а.
// MCP требует этот step для stateful подключений: иначе 400 "Mcp-Session-Id header is required".
func mcpInitialize(ctx context.Context, apiKey string) (string, error) {
	reqBody, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{},
			"clientInfo": map[string]interface{}{
				"name":    "zyper-minter",
				"version": "1.0",
			},
		},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://mcp.opensea.io/mcp", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("init: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // читаем всё для keep-alive

	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		sid = resp.Header.Get("mcp-session-id") // на случай lowercase
	}
	if sid == "" {
		return "", fmt.Errorf("no Mcp-Session-Id in response headers (status=%d)", resp.StatusCode)
	}
	return sid, nil
}

// dumpMCPToolSchemas — дёргает tools/list один раз на первом доступном ключе
// и пишет схему интересных тулзов в лог. Это НАСТОЯЩАЯ документация —
// сервер сам отдаёт inputSchema с required/optional полями.
func dumpMCPToolSchemas(cfg *Config) {
	needMCP := cfg.Mode == "mcp" || cfg.Mode == "both" || cfg.Mode == "all" ||
		(cfg.HybridMode && cfg.PrefetchMcpLanes > 0)
	if !needMCP {
		return
	}
	// Берём первый ключ, у которого получилось инициализировать сессию
	var apiKey, sid string
	for _, k := range cfg.apiKeys {
		if v, ok := mcpSessions.Load(k); ok {
			apiKey = k
			sid = v.(string)
			break
		}
	}
	if apiKey == "" {
		log.Printf("[mcp-schema] no initialized session, skip dump")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reqBody, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
		"params":  map[string]interface{}{},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://mcp.opensea.io/mcp", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)

	resp, err := httpClient.Do(req)
	if err != nil {
		log.Printf("[mcp-schema] http: %v", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		log.Printf("[mcp-schema] status=%d body=%s", resp.StatusCode, truncate(string(body), 400))
		return
	}

	// MCP может ответить event-stream'ом ("data: {...}\n\n") или plain JSON — обрабатываем оба
	jsonBody := string(body)
	if strings.HasPrefix(strings.TrimSpace(jsonBody), "event:") || strings.Contains(jsonBody, "\ndata: ") {
		for _, line := range strings.Split(jsonBody, "\n") {
			if strings.HasPrefix(line, "data: ") {
				jsonBody = strings.TrimPrefix(line, "data: ")
				break
			}
		}
	}

	var r struct {
		Result struct {
			Tools []struct {
				Name        string             `json:"name"`
				Description string             `json:"description"`
				InputSchema stdjson.RawMessage `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(jsonBody), &r); err != nil {
		log.Printf("[mcp-schema] decode: %v body=%s", err, truncate(jsonBody, 400))
		return
	}

	interesting := map[string]bool{
		"get_mint_action":             true,
		"check_drop_eligibility":      true,
		"get_drop_details":            true,
		"build_drop_mint_transaction": true,
	}
	log.Printf("[mcp-schema] got %d tools total", len(r.Result.Tools))
	for _, t := range r.Result.Tools {
		if !interesting[t.Name] {
			continue
		}
		log.Printf("[mcp-schema] ─── %s ───", t.Name)
		log.Printf("[mcp-schema] desc: %s", t.Description)
		// pretty print input schema
		var pretty bytes.Buffer
		if stdjson.Indent(&pretty, t.InputSchema, "  ", "  ") == nil {
			for _, line := range strings.Split(pretty.String(), "\n") {
				log.Printf("[mcp-schema]   %s", line)
			}
		} else {
			log.Printf("[mcp-schema]   %s", string(t.InputSchema))
		}
	}
}

// initMCPSessions — параллельно инициализирует MCP сессии для всех ключей.
// Запускается ОДИН раз на старте, до polling'а.
func initMCPSessions(cfg *Config) {
	// MCP sessions нужны для любого режима где MCP транспорт активен:
	// polling mode = mcp|both|all; hybrid prefetch = PrefetchMcpLanes > 0
	needMCP := cfg.Mode == "mcp" || cfg.Mode == "both" || cfg.Mode == "all" ||
		(cfg.HybridMode && cfg.PrefetchMcpLanes > 0)
	if !needMCP {
		return
	}
	log.Printf("[mcp-init] initializing sessions for %d keys...", len(cfg.apiKeys))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var ok, fail atomic.Int32
	for _, k := range cfg.apiKeys {
		wg.Add(1)
		go func(apiKey string) {
			defer wg.Done()
			sid, err := mcpInitialize(ctx, apiKey)
			if err != nil {
				fail.Add(1)
				return
			}
			mcpSessions.Store(apiKey, sid)
			ok.Add(1)
		}(k)
	}
	wg.Wait()
	log.Printf("[mcp-init] ok=%d fail=%d", ok.Load(), fail.Load())
}

// ─── FETCHERS ───────────────────────────────────────────────────────────

func fetchREST(ctx context.Context, cfg *Config, apiKey, minter string) (*MintAction, error) {
	start := time.Now()
	// Request body по официальной доке OS (build_drop_mint_transaction):
	//   minter              — wallet address (required)
	//   quantity            — 1..100 (required)
	//   skip_balance_check  — true чтобы OS НЕ проверял баланс → быстрее voucher
	reqBody, _ := json.Marshal(map[string]interface{}{
		"minter":             minter,
		"quantity":           cfg.Quantity,
		"skip_balance_check": true,
	})
	url := fmt.Sprintf("https://api.opensea.io/api/v2/drops/%s/mint", cfg.Slug)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := pickHTTPClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		// REST error shape: {"errors":["..."],"code":"..."}
		var errResp struct {
			Errors []string `json:"errors"`
			Code   string   `json:"code"`
		}
		json.Unmarshal(body, &errResp)
		if errResp.Code != "" {
			return nil, fmt.Errorf("rest %d code=%s msg=%s", resp.StatusCode, errResp.Code, strings.Join(errResp.Errors, " | "))
		}
		// Неизвестный error shape — печатаем raw body
		return nil, fmt.Errorf("rest %d raw=%s", resp.StatusCode, truncate(string(body), cfg.LogBodyChars))
	}
	// РЕАЛЬНЫЙ shape REST ответа (проверено на реальном дропе bobobearsnft):
	//   {"to": "0x...", "data": "0x...", "value": "<decimal>", "chain": "...", "stage_uuid": "...", ...}
	// Плюс fallback'и на другие возможные shape'ы (MCP-style, snake_case wrapped).
	var r struct {
		// Shape 1: плоский top-level (ACTUAL OS REST shape) ← primary
		To    string `json:"to"`
		Value string `json:"value"`
		Data  string `json:"data"`
		// Shape 2: legacy wrapped {transaction: {...}}
		Transaction struct {
			To    string `json:"to"`
			Value string `json:"value"`
			Data  string `json:"data"`
		} `json:"transaction"`
		// Shape 3: MCP-style
		MintAction struct {
			TransactionData struct {
				To    string `json:"to"`
				Value string `json:"value"`
				Data  string `json:"data"`
			} `json:"transactionData"`
		} `json:"mintAction"`
		// Shape 4: flat camelCase wrapped
		TransactionData struct {
			To    string `json:"to"`
			Value string `json:"value"`
			Data  string `json:"data"`
		} `json:"transactionData"`
		// Shape 5: snake_case wrapped
		TransactionDataSnake struct {
			To    string `json:"to"`
			Value string `json:"value"`
			Data  string `json:"data"`
		} `json:"transaction_data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("rest decode: %w body=%s", err, truncate(string(body), cfg.LogBodyChars))
	}

	// Пробуем варианты по приоритету (top-level — реальный shape OS REST)
	var to, value, data string
	switch {
	case r.To != "":
		to, value, data = r.To, r.Value, r.Data
	case r.Transaction.To != "":
		to, value, data = r.Transaction.To, r.Transaction.Value, r.Transaction.Data
	case r.MintAction.TransactionData.To != "":
		to = r.MintAction.TransactionData.To
		value = r.MintAction.TransactionData.Value
		data = r.MintAction.TransactionData.Data
	case r.TransactionData.To != "":
		to, value, data = r.TransactionData.To, r.TransactionData.Value, r.TransactionData.Data
	case r.TransactionDataSnake.To != "":
		to = r.TransactionDataSnake.To
		value = r.TransactionDataSnake.Value
		data = r.TransactionDataSnake.Data
	default:
		return nil, fmt.Errorf("rest unknown shape, raw=%s", truncate(string(body), 600))
	}
	if value == "" {
		value = "0"
	}
	a, err := parseMintAction(to, value, data)
	if err != nil {
		return nil, err
	}
	a.Source = "rest"
	a.Elapsed = time.Since(start)
	// Диагностический dump первого успешного REST response'а.
	firstRestDumped.Do(func() {
		log.Printf("[rest-shape] FIRST SUCCESS body=%s", truncate(string(body), 800))
	})
	return a, nil
}

func fetchMCP(ctx context.Context, cfg *Config, apiKey, minter string) (*MintAction, error) {
	start := time.Now()
	reqBody, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name": "get_mint_action",
			"arguments": map[string]interface{}{
				"collectionSlug": cfg.Slug,
				"minterAddress":  minter,
				"quantity":       cfg.Quantity,
			},
		},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://mcp.opensea.io/mcp", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json, text/event-stream")
	// Mcp-Session-Id header — обязателен для вызовов после initialize
	if sid, ok := mcpSessions.Load(apiKey); ok {
		req.Header.Set("Mcp-Session-Id", sid.(string))
	}

	resp, err := pickHTTPClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("mcp %d: %s", resp.StatusCode, truncate(string(body), cfg.LogBodyChars))
	}
	// SSE unwrap: если ответ пришёл как event-stream, вытащим JSON из "data: ..."
	jsonBody := body
	if bytes.Contains(body, []byte("\ndata: ")) || bytes.HasPrefix(bytes.TrimSpace(body), []byte("event:")) {
		for _, line := range bytes.Split(body, []byte("\n")) {
			if bytes.HasPrefix(line, []byte("data: ")) {
				jsonBody = bytes.TrimPrefix(line, []byte("data: "))
				break
			}
		}
	}
	var r mcpToolResp
	if err := json.Unmarshal(jsonBody, &r); err != nil {
		return nil, fmt.Errorf("mcp decode: %w body=%s", err, truncate(string(body), cfg.LogBodyChars))
	}
	if r.Error != nil {
		return nil, fmt.Errorf("mcp err code=%d msg=%s", r.Error.Code, r.Error.Message)
	}
	if len(r.Result.Content) == 0 {
		return nil, fmt.Errorf("mcp empty content")
	}
	rawText := r.Result.Content[0].Text
	// РЕАЛЬНАЯ схема MCP get_mint_action:
	//   { "mintAction": { "transactionData": { "to": "...", "data": "0x...", "value"?: "..." } } }
	// Плюс fallback'и — если MCP начнёт шейпы менять, всё равно поймаем.
	var inner struct {
		// Shape 1: MCP (actual)
		MintAction struct {
			TransactionData struct {
				To    string `json:"to"`
				Value string `json:"value"`
				Data  string `json:"data"`
			} `json:"transactionData"`
		} `json:"mintAction"`
		// Shape 2: flat top-level (как у REST)
		To    string `json:"to"`
		Value string `json:"value"`
		Data  string `json:"data"`
		// Shape 3: wrapped flat
		TransactionData struct {
			To    string `json:"to"`
			Value string `json:"value"`
			Data  string `json:"data"`
		} `json:"transactionData"`
		// MCP error shape (бывает тут же в content как JSON):
		Error  string   `json:"error"`
		Errors []string `json:"errors"`
		Code   string   `json:"code"`
	}
	if err := json.Unmarshal([]byte(rawText), &inner); err != nil {
		return nil, fmt.Errorf("mcp inner decode: %w text=%s", err, truncate(rawText, cfg.LogBodyChars))
	}
	// Если OS вернул в content ошибку как JSON — показываем код
	if inner.Error != "" || inner.Code != "" {
		msg := inner.Error
		if msg == "" {
			msg = strings.Join(inner.Errors, " | ")
		}
		return nil, fmt.Errorf("mcp inner-err code=%s msg=%s", inner.Code, msg)
	}

	var txTo, txValue, txData string
	switch {
	case inner.MintAction.TransactionData.To != "":
		txTo = inner.MintAction.TransactionData.To
		txValue = inner.MintAction.TransactionData.Value
		txData = inner.MintAction.TransactionData.Data
	case inner.To != "":
		txTo, txValue, txData = inner.To, inner.Value, inner.Data
	case inner.TransactionData.To != "":
		txTo = inner.TransactionData.To
		txValue = inner.TransactionData.Value
		txData = inner.TransactionData.Data
	default:
		return nil, fmt.Errorf("mcp unknown shape, raw=%s", truncate(rawText, 600))
	}
	if txValue == "" {
		txValue = "0"
	}
	a, err := parseMintAction(txTo, txValue, txData)
	if err != nil {
		return nil, err
	}
	a.Source = "mcp"
	a.Elapsed = time.Since(start)
	// Диагностический dump первого успешного MCP response'а (inner JSON).
	firstMCPDumped.Do(func() {
		log.Printf("[mcp-shape] FIRST SUCCESS inner=%s", truncate(rawText, 800))
	})
	return a, nil
}

func parseMintAction(toStr, valueStr, dataStr string) (*MintAction, error) {
	if !common.IsHexAddress(toStr) {
		return nil, fmt.Errorf("bad to: %q", toStr)
	}
	value := new(big.Int)
	v := strings.TrimPrefix(valueStr, "0x")
	if _, ok := value.SetString(v, 10); !ok {
		if _, ok := value.SetString(v, 16); !ok {
			return nil, fmt.Errorf("bad value: %q", valueStr)
		}
	}
	data, err := hex.DecodeString(strings.TrimPrefix(dataStr, "0x"))
	if err != nil {
		return nil, fmt.Errorf("bad data hex: %w", err)
	}
	return &MintAction{
		To:    common.HexToAddress(toStr),
		Value: value,
		Data:  data,
	}, nil
}

// ─── CONTINUOUS POLL ────────────────────────────────────────────────────

// pollForVoucher — для одного кошелька: тикер, burst'ы, race между всеми запросами.
// keyBase — стартовый индекс в пуле ключей (разные кошельки — разные отсеки пула).
// Возвращает первый valid voucher или timeout.
func pollForVoucher(cfg *Config, minter string, keyBase int, logPrefix string) (*MintAction, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	winner := make(chan *MintAction, 1)
	var tickCounter atomic.Int64 // счётчик tick'ов, для назначения keyIdx

	// Расчёт когда начинать и когда стопать.
	target := time.UnixMilli(cfg.TargetTimeMs)
	startAt := target.Add(time.Duration(cfg.PrefireOffsetMs) * time.Millisecond)
	deadline := target.Add(time.Duration(cfg.DeadlineMs) * time.Millisecond)

	// Ждём старта
	if wait := time.Until(startAt); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	log.Printf("%s poll start → deadline in %s", logPrefix, time.Until(deadline))

	// Тикер — начнёт выдавать tick'и через PollIntervalMs после Start.
	// Чтобы первый tick был сразу — fire перед первым тиком вручную.
	fireBurst(ctx, cfg, minter, keyBase, &tickCounter, winner, logPrefix)

	ticker := time.NewTicker(time.Duration(cfg.PollIntervalMs) * time.Millisecond)
	defer ticker.Stop()
	deadlineChan := time.After(time.Until(deadline))

	for {
		select {
		case a := <-winner:
			return a, nil
		case <-ticker.C:
			// Если winner уже пришёл, ctx отменён — fireBurst сам ничего не сделает
			fireBurst(ctx, cfg, minter, keyBase, &tickCounter, winner, logPrefix)
		case <-deadlineChan:
			cancel()
			return nil, fmt.Errorf("deadline exceeded")
		}
	}
}

// fireBurst — один tick: запускает rest_burst + mcp_burst параллельных запросов.
// Ключи раскиданы так, что REST и MCP на одном tick'е берут РАЗНЫЕ ключи
// (чтобы не кушать один и тот же ключ в оба лейна одновременно — rate limit).
func fireBurst(ctx context.Context, cfg *Config, minter string, keyBase int,
	tickCounter *atomic.Int64, winner chan<- *MintAction, logPrefix string) {
	if ctx.Err() != nil {
		return
	}
	tick := int(tickCounter.Add(1) - 1)
	restBurst, mcpBurst, gqlBurst := effectiveBursts(cfg)
	totalBurst := restBurst + mcpBurst + gqlBurst

	fire := func(endpoint string, keyIdx int) {
		apiKey := cfg.apiKeys[keyIdx%len(cfg.apiKeys)]
		var a *MintAction
		var err error
		switch endpoint {
		case "rest":
			a, err = fetchREST(ctx, cfg, apiKey, minter)
		case "mcp":
			a, err = fetchMCP(ctx, cfg, apiKey, minter)
		case "gql":
			a, err = fetchGraphQL(ctx, cfg, apiKey, minter)
		}
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("%s tick%d %s key=%d FAIL: %s", logPrefix, tick, endpoint, keyIdx, err)
			}
			return
		}
		a.KeyIdx = keyIdx
		a.TickIdx = tick
		log.Printf("%s tick%d %s key=%d OK %s value=%s", logPrefix, tick, endpoint, keyIdx, a.Elapsed, a.Value)
		select {
		case winner <- a:
		default:
		}
	}

	// Ключи этого tick'а: [burstBase, burstBase+totalBurst)
	burstBase := keyBase + tick*totalBurst
	if restBurst > 0 {
		for i := 0; i < restBurst; i++ {
			go fire("rest", burstBase+i)
		}
	}
	if mcpBurst > 0 {
		for i := 0; i < mcpBurst; i++ {
			go fire("mcp", burstBase+restBurst+i)
		}
	}
	if gqlBurst > 0 {
		for i := 0; i < gqlBurst; i++ {
			go fire("gql", burstBase+restBurst+mcpBurst+i)
		}
	}
}

// effectiveBursts — возвращает актуальные размеры burst'ов для REST и MCP
// с учётом legacy BurstSize и выбранного Mode.
// Mode options:
//
//	"rest" | "mcp" | "gql" — один lane включён
//	"both" — REST + MCP (legacy)
//	"all" — REST + MCP + GQL (все 3 транспорта)
func effectiveBursts(cfg *Config) (restBurst, mcpBurst, gqlBurst int) {
	switch cfg.Mode {
	case "rest":
		restBurst = cfg.RestBurst
		if restBurst == 0 {
			restBurst = cfg.BurstSize
		}
	case "mcp":
		mcpBurst = cfg.McpBurst
		if mcpBurst == 0 {
			mcpBurst = cfg.BurstSize
		}
	case "gql":
		gqlBurst = cfg.GqlBurst
		if gqlBurst == 0 {
			gqlBurst = cfg.BurstSize
		}
	case "both":
		restBurst = cfg.RestBurst
		mcpBurst = cfg.McpBurst
		if restBurst == 0 && mcpBurst == 0 {
			restBurst = cfg.BurstSize
			mcpBurst = cfg.BurstSize
		}
	case "all":
		restBurst = cfg.RestBurst
		mcpBurst = cfg.McpBurst
		gqlBurst = cfg.GqlBurst
		if restBurst == 0 {
			restBurst = cfg.BurstSize
		}
		if mcpBurst == 0 {
			mcpBurst = cfg.BurstSize
		}
		if gqlBurst == 0 {
			gqlBurst = cfg.BurstSize
		}
	}
	return
}

// ─── BROADCAST ──────────────────────────────────────────────────────────

// txSkeleton — пре-вычисленные значения которые НЕ зависят от voucher'а.
// Заготавливается параллельно с pollForVoucher: если voucher придёт за 50мс,
// подпись вылетит мгновенно, а не ждёт эти ecdsa-предпосылки.
type txSkeleton struct {
	privKey   *ecdsa.PrivateKey
	chainID   *big.Int
	signer    types.Signer
	tipWei    *big.Int
	maxFeeWei *big.Int
	nonce     uint64
	gas       uint64
}

func prepareSkeleton(cfg *Config, privKeyHex string, nonce uint64) (*txSkeleton, error) {
	privKey, err := crypto.HexToECDSA(strings.TrimPrefix(privKeyHex, "0x"))
	if err != nil {
		return nil, fmt.Errorf("priv parse: %w", err)
	}
	chainID := big.NewInt(cfg.ChainID)
	return &txSkeleton{
		privKey:   privKey,
		chainID:   chainID,
		signer:    types.LatestSignerForChainID(chainID),
		tipWei:    big.NewInt(int64(cfg.TipGwei * 1e9)),
		maxFeeWei: big.NewInt(int64(cfg.MaxFeeGwei * 1e9)),
		nonce:     nonce,
		gas:       cfg.GasLimit,
	}, nil
}

// broadcastWithSkeleton — быстрый путь: skeleton уже готов, только склеиваем
// voucher-specific поля (To/Value/Data), подписываем и broadcast.
func broadcastWithSkeleton(cfg *Config, sk *txSkeleton, action *MintAction) (string, error) {
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   sk.chainID,
		Nonce:     sk.nonce,
		GasTipCap: sk.tipWei,
		GasFeeCap: sk.maxFeeWei,
		Gas:       sk.gas,
		To:        &action.To,
		Value:     action.Value,
		Data:      action.Data,
	})
	signedTx, err := types.SignTx(tx, sk.signer, sk.privKey)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	rawBytes, _ := signedTx.MarshalBinary()
	return rpcSendRawTx(cfg, "0x"+hex.EncodeToString(rawBytes))
}

// fetchAllNonces — параллельно тянет pending nonce для каждого кошелька.
// Используется и на startup (warmup), и на T-60s refresh (actual).
func fetchAllNonces(cfg *Config) map[string]uint64 {
	log.Printf("[nonce] fetching for %d wallets...", len(cfg.privKeys))
	nonces := make(map[string]uint64, len(cfg.privKeys))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, p := range cfg.privKeys {
		wg.Add(1)
		go func(priv string) {
			defer wg.Done()
			key, err := crypto.HexToECDSA(strings.TrimPrefix(priv, "0x"))
			if err != nil {
				return
			}
			addr := crypto.PubkeyToAddress(key.PublicKey)
			n, err := getNonce(cfg, addr)
			if err != nil {
				log.Printf("[nonce] fail %s: %v", addr.Hex()[:10], err)
				return
			}
			mu.Lock()
			nonces[priv] = n
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	log.Printf("[nonce] got %d/%d", len(nonces), len(cfg.privKeys))
	return nonces
}

// rpcSessions — ПУЛ azuretls сессий для RPC-запросов. Каждая сессия держит
// СВОЙ transport/connection pool, поэтому N сессий = N независимых TCP+TLS
// коннектов к sequencer'у (HTTP/2 мультиплексирует только в рамках одной
// сессии, не между ними).
//
// Зачем: sequencer.mainnet.chain.robinhood.com имеет per-connection ratelimit
// и per-connection flow control на HTTP/2 streams. Несколько параллельных
// broadcast'ов из разных кошельков на один shared коннект могут упереться
// в HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS или head-of-line блокировку.
// N сессий размазывают нагрузку по N независимым коннектам.
//
// Round-robin через atomic counter: лёгкий, не требует lock.
var (
	rpcSessions   []*tls_client.Session
	rpcSessionIdx atomic.Uint64
)

// initRPCClient — создаёт pool из RPCPoolSize сессий с Chrome TLS fingerprint.
// Keep-alive и connection pool azuretls держит сам (per-session).
func initRPCClient(cfg *Config) {
	poolSize := cfg.RPCPoolSize
	if poolSize == 0 {
		// Auto: по одной сессии на каждые 4 кошелька, минимум 4, максимум 16.
		// Больше 16 — упираемся в rate limit самого sequencer'а (~70 rps).
		poolSize = len(cfg.privKeys) / 4
		if poolSize < 4 {
			poolSize = 4
		}
		if poolSize > 16 {
			poolSize = 16
		}
	}

	rpcSessions = make([]*tls_client.Session, poolSize)
	for i := 0; i < poolSize; i++ {
		s := tls_client.NewSession()
		s.Browser = tls_client.Chrome
		s.SetTimeout(time.Duration(cfg.RPCTimeoutMs) * time.Millisecond)
		s.OrderedHeaders = tls_client.OrderedHeaders{
			{"content-type", "application/json"},
			{"accept", "*/*"},
			{"accept-language", "en-US,en;q=0.9"},
			{"accept-encoding", "gzip, deflate, br"},
			{"sec-ch-ua", `"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"`},
			{"sec-ch-ua-mobile", "?0"},
			{"sec-ch-ua-platform", `"Windows"`},
			{"sec-fetch-dest", "empty"},
			{"sec-fetch-mode", "cors"},
			{"sec-fetch-site", "same-origin"},
		}
		rpcSessions[i] = s
	}
	log.Printf("[rpc] session pool: %d independent azuretls sessions (= %d TCP per RPC)",
		poolSize, poolSize)
}

// pickRPCSession — round-robin selector. Lock-free через atomic.
func pickRPCSession() *tls_client.Session {
	n := rpcSessionIdx.Add(1) - 1
	return rpcSessions[n%uint64(len(rpcSessions))]
}

// rpcPost — POST к RPC endpoint'у через одну из сессий пула (round-robin).
// Уважает ctx: запускаем POST в горутине, bail'имся при ctx.Done().
func rpcPost(ctx context.Context, cfg *Config, rpcURL string, payload []byte) ([]byte, error) {
	type ret struct {
		body []byte
		err  error
	}
	ch := make(chan ret, 1)
	session := pickRPCSession()
	go func() {
		resp, err := session.Post(rpcURL, payload)
		if err != nil {
			ch <- ret{nil, err}
			return
		}
		ch <- ret{resp.Body, nil}
	}()
	select {
	case r := <-ch:
		return r.body, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// getNonce — пытается по порядку все RPC из списка, возвращает первый успешный.
// (Для nonce fetch параллелить не стоит — тратит RPS впустую, достаточно последовательного fallback'а.)
func getNonce(cfg *Config, from common.Address) (uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.RPCTimeoutMs)*time.Millisecond)
	defer cancel()
	payload, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "eth_getTransactionCount",
		"params":  []interface{}{from.Hex(), "pending"},
		"id":      1,
	})
	var lastErr error
	for _, rpcURL := range cfg.RPCURLs {
		raw, err := rpcPost(ctx, cfg, rpcURL, payload)
		if err != nil {
			lastErr = err
			continue
		}
		var r struct {
			Result string `json:"result"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			lastErr = err
			continue
		}
		n, ok := new(big.Int).SetString(strings.TrimPrefix(r.Result, "0x"), 16)
		if !ok {
			lastErr = fmt.Errorf("bad nonce resp: %q", r.Result)
			continue
		}
		return n.Uint64(), nil
	}
	return 0, fmt.Errorf("all RPCs failed: %w", lastErr)
}

// rpcSendRawTx — FAN-OUT broadcast: шлём tx параллельно на ВСЕ RPC из списка,
// первый успешный ответ забирает гонку, остальные игнорируются (включая nonce too low).
// Возвращает hash + имя RPC-победителя + timing по каждому endpoint'у для лога.
func rpcSendRawTx(cfg *Config, rawHex string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.RPCTimeoutMs)*time.Millisecond)
	defer cancel()
	payload, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "eth_sendRawTransaction",
		"params":  []interface{}{rawHex},
		"id":      1,
	})

	type result struct {
		hash string
		rpc  string
		dt   time.Duration
		err  error
	}

	results := make(chan result, len(cfg.RPCURLs))
	for _, rpcURL := range cfg.RPCURLs {
		go func(rpcURL string) {
			start := time.Now()
			raw, err := rpcPost(ctx, cfg, rpcURL, payload)
			dt := time.Since(start)
			if err != nil {
				results <- result{rpc: rpcURL, dt: dt, err: err}
				return
			}
			var r struct {
				Result string `json:"result"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				results <- result{rpc: rpcURL, dt: dt, err: fmt.Errorf("decode: %w body=%s", err, string(raw))}
				return
			}
			if r.Error != nil {
				results <- result{rpc: rpcURL, dt: dt, err: fmt.Errorf("%s", r.Error.Message)}
				return
			}
			// Guard: RPC может вернуть {"jsonrpc":"2.0","id":1} без result и без error
			if r.Result == "" {
				results <- result{rpc: rpcURL, dt: dt, err: fmt.Errorf("empty result body=%s", truncate(string(raw), 200))}
				return
			}
			results <- result{hash: r.Result, rpc: rpcURL, dt: dt}
		}(rpcURL)
	}

	// Возвращаем на первом OK (не ждём медленные RPC — может быть 10с на самом медленном).
	// Оставшиеся результаты логируем асинхронно для диагностики.
	total := len(cfg.RPCURLs)
	collected := 0
	var winner *result
	var earlyErrs []result
	for collected < total {
		r := <-results
		collected++
		if r.err == nil {
			winner = &r
			cancel() // отменяем ctx для оставшихся (rpcPost нужно уважать ctx — см. fix #5)
			// Логируем победителя + собранные ошибки сразу
			for _, e := range earlyErrs {
				log.Printf("[rpc] %s err=%v dt=%s", shortRPC(e.rpc), e.err, e.dt)
			}
			safeHash := winner.hash
			if len(safeHash) > 12 {
				safeHash = safeHash[:12]
			}
			log.Printf("[rpc] %s OK hash=%s dt=%s (winner)", shortRPC(winner.rpc), safeHash, winner.dt)
			// Остальные ответы собираем в фоне для диагностики
			remaining := total - collected
			if remaining > 0 {
				go func(n int) {
					for i := 0; i < n; i++ {
						rr := <-results
						if rr.err != nil {
							log.Printf("[rpc-late] %s err=%v dt=%s", shortRPC(rr.rpc), rr.err, rr.dt)
						} else {
							sh := rr.hash
							if len(sh) > 12 {
								sh = sh[:12]
							}
							log.Printf("[rpc-late] %s OK hash=%s dt=%s", shortRPC(rr.rpc), sh, rr.dt)
						}
					}
				}(remaining)
			}
			return winner.hash, nil
		}
		earlyErrs = append(earlyErrs, r)
	}

	// Сюда дошли только если все RPC вернули ошибку
	for _, r := range earlyErrs {
		log.Printf("[rpc] %s err=%v dt=%s", shortRPC(r.rpc), r.err, r.dt)
	}
	return "", fmt.Errorf("all %d RPCs failed", total)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// shortRPC — короткое имя для логов (hostname из URL).
func shortRPC(url string) string {
	s := strings.TrimPrefix(url, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/?"); i > 0 {
		s = s[:i]
	}
	return s
}

// prewarmRPCs — прогревает КАЖДУЮ сессию из пула отдельно, чтобы на каждой
// установился свой TCP+TLS к каждому RPC.
//
// Round-robin через pickRPCSession сам по себе не прогреет все сессии равномерно,
// поэтому здесь явно итерируем по rpcSessions и бьём cheap eth_chainId напрямую
// через каждую (минуя round-robin). Результат: pool_size × len(RPCs) warm conn'ов.
//
// RPCPrewarmCount — сколько probe запросов на сессию на RPC (default 2:
// первый ставит TCP+TLS, второй подтверждает keep-alive).
func prewarmRPCs(cfg *Config) {
	if len(cfg.RPCURLs) == 0 || len(rpcSessions) == 0 {
		return
	}
	n := cfg.RPCPrewarmCount
	if n == 0 {
		n = 2
	}
	if n > 10 {
		n = 10
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "method": "eth_chainId", "params": []interface{}{}, "id": 1,
	})

	var wg sync.WaitGroup
	for sessionIdx, session := range rpcSessions {
		for _, rpcURL := range cfg.RPCURLs {
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(s *tls_client.Session, url string, sIdx, probe int) {
					defer wg.Done()
					// Stagger: разные сессии × разные probe'ы — чтобы не словить burst rate limit
					time.Sleep(time.Duration((sIdx*5+probe*15)%100) * time.Millisecond)
					_, _ = s.Post(url, payload)
				}(session, rpcURL, sessionIdx, i)
			}
		}
	}
	wg.Wait()
	totalConns := len(rpcSessions) * len(cfg.RPCURLs)
	log.Printf("[rpc-prewarm] %d warm HTTP/2 conns established (%d sessions × %d RPCs, %d probes each)",
		totalConns, len(rpcSessions), len(cfg.RPCURLs), n)
}

// ─── WALLET LOOP ────────────────────────────────────────────────────────

func mintWallet(cfg *Config, walletIdx int, privKey string, nonce uint64) {
	key, _ := crypto.HexToECDSA(strings.TrimPrefix(privKey, "0x"))
	minter := crypto.PubkeyToAddress(key.PublicKey).Hex()
	short := minter[:6] + ".." + minter[len(minter)-4:]
	logPrefix := fmt.Sprintf("[%s]", short)

	// Pre-sign skeleton ПАРАЛЛЕЛЬНО с polling'ом — скипаем ecdsa setup overhead
	// в hot path, когда voucher придёт.
	skeleton, err := prepareSkeleton(cfg, privKey, nonce)
	if err != nil {
		log.Printf("%s skeleton fail: %v", logPrefix, err)
		return
	}

	// Каждый кошелёк берёт свой "отсек" в пуле ключей чтоб не коллидить с соседями.
	// Отсек = walletIdx × maxTicks × (restBurst+mcpBurst+gqlBurst)
	totalMs := (-cfg.PrefireOffsetMs) + cfg.DeadlineMs
	maxTicks := totalMs/cfg.PollIntervalMs + 2
	restBurst, mcpBurst, gqlBurst := effectiveBursts(cfg)
	totalBurstPerTick := restBurst + mcpBurst + gqlBurst
	keyBase := walletIdx * maxTicks * totalBurstPerTick

	action, err := pollForVoucher(cfg, minter, keyBase, logPrefix)
	if err != nil {
		log.Printf("%s FAIL: %v", logPrefix, err)
		return
	}
	log.Printf("%s VOUCHER source=%s key=%d tick=%d elapsed=%s value=%s",
		logPrefix, action.Source, action.KeyIdx, action.TickIdx, action.Elapsed, action.Value)

	// Max price guard
	if cfg.MaxPriceEth > 0 {
		maxWei := big.NewInt(int64(cfg.MaxPriceEth * 1e18))
		if action.Value.Cmp(maxWei) > 0 {
			log.Printf("%s ABORT: value %s > max %s", logPrefix, action.Value, maxWei)
			return
		}
	}

	t0 := time.Now()
	hash, err := broadcastWithSkeleton(cfg, skeleton, action)
	bcDt := time.Since(t0)
	if err != nil {
		log.Printf("%s BROADCAST FAIL: %v (elapsed=%s)", logPrefix, err, bcDt)
		return
	}
	log.Printf("%s SENT hash=%s broadcast=%s", logPrefix, hash, bcDt)
}

// ─── MAIN ───────────────────────────────────────────────────────────────

func main() {
	configPath := flag.String("config", "config.yaml", "path to config.yaml")
	flag.Parse()

	cfgBytes, err := os.ReadFile(*configPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(cfgBytes, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	applyDefaults(&cfg)

	// Log output
	if cfg.LogFile != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("open log: %v", err)
		}
		log.SetOutput(io.MultiWriter(os.Stdout, f))
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// Сначала грузим ключи и приваты — initHTTPClient нужен privKeys count для pool sizing
	cfg.apiKeys, err = readLines(cfg.KeysFile)
	if err != nil {
		log.Fatalf("read keys: %v", err)
	}
	cfg.privKeys, err = readLines(cfg.WalletsFile)
	if err != nil {
		log.Fatalf("read wallets: %v", err)
	}
	if len(cfg.apiKeys) == 0 || len(cfg.privKeys) == 0 {
		log.Fatalf("keys.txt и wallets.txt не могут быть пустыми")
	}

	// Transport'ы готовим после загрузки privKeys — нужен их count для pool size
	initHTTPClient(&cfg)
	initRPCClient(&cfg)
	initGraphQLProxies(&cfg)

	rb, mb, gb := effectiveBursts(&cfg)
	log.Printf("[setup] slug=%s mode=%s hybrid=%t rest_burst=%d mcp_burst=%d gql_burst=%d interval=%dms prefire=%dms deadline=%dms | %d keys, %d wallets",
		cfg.Slug, cfg.Mode, cfg.HybridMode, rb, mb, gb, cfg.PollIntervalMs,
		cfg.PrefireOffsetMs, cfg.DeadlineMs, len(cfg.apiKeys), len(cfg.privKeys))
	if cfg.HybridMode {
		log.Printf("[setup] hybrid: lead=%dms hold=%dms rest_lanes=%d mcp_lanes=%d gql_lanes=%d fallback=T+%dms",
			cfg.PrefetchLeadMs, cfg.PrefetchHoldMs,
			cfg.PrefetchRestLanes, cfg.PrefetchMcpLanes, cfg.PrefetchGqlLanes,
			cfg.FallbackDelayMs)
	}

	go prewarm(&cfg)

	// MCP требует sessionId — инициализируем для каждого ключа параллельно
	initMCPSessions(&cfg)

	// Дампим схему тулзов с сервера — это настоящая дока, никаких догадок.
	dumpMCPToolSchemas(&cfg)

	// Prefetch nonces параллельно до старта
	nonces := fetchAllNonces(&cfg)

	// REFRESH за 60 сек до T0 — MCP сессии протухли, prewarm коннекты протухли (idle_conn_timeout=90s).
	// Запускаем за час → спим до T-60s → переиниц сессии + перефетч nonces + перепрогрев коннектов → polling.
	target := time.UnixMilli(cfg.TargetTimeMs)
	refreshAt := target.Add(-60 * time.Second)
	if wait := time.Until(refreshAt); wait > 10*time.Second {
		log.Printf("[sleep] %s до T-60s refresh (target=%s)", wait, target.UTC().Format("15:04:05 UTC"))
		time.Sleep(wait)
		log.Printf("[refresh] re-init MCP sessions...")
		mcpSessions = sync.Map{} // очистить старые
		initMCPSessions(&cfg)
		log.Printf("[refresh] re-fetching nonces...")
		nonces = fetchAllNonces(&cfg)
		log.Printf("[refresh] re-prewarm OS connections...")
		prewarm(&cfg)
	} else {
		log.Printf("[sleep] skip refresh, T-60s already passed or close (wait=%s)", wait)
	}

	// Прогрев RPC: открываем keep-alive коннекты к drpc + rh-rpc.zyper.app + другие
	// — на дропе первый eth_sendRawTransaction не платит за TCP+TLS handshake.
	prewarmRPCs(&cfg)

	// ── FINAL PREWARM за ~5s до T0 ──
	// CloudFlare и некоторые RPC edges отваливаются по idle timeout (60-100s).
	// За 55 секунд между T-60 prewarm и T0 часть коннектов может быть reset.
	// Освежаем прямо перед hit — чтобы первый pop не платил TLS handshake.
	finalWarmAt := target.Add(-5 * time.Second)
	if wait := time.Until(finalWarmAt); wait > 0 {
		log.Printf("[sleep] %s до T-5s final prewarm", wait)
		time.Sleep(wait)
		log.Printf("[final-prewarm] refreshing OS + RPC TCPs...")
		prewarm(&cfg)
		prewarmRPCs(&cfg)
	}

	// Все кошельки параллельно
	var wg sync.WaitGroup
	t0 := time.Now()
	for i, priv := range cfg.privKeys {
		nonce, ok := nonces[priv]
		if !ok {
			continue
		}
		wg.Add(1)
		go func(idx int, p string, n uint64) {
			defer wg.Done()
			if cfg.HybridMode {
				hybridMintWallet(&cfg, idx, p, n)
			} else {
				mintWallet(&cfg, idx, p, n)
			}
		}(i, priv, nonce)
	}
	wg.Wait()
	log.Printf("[DONE] total elapsed=%s", time.Since(t0))
}

func applyDefaults(cfg *Config) {
	if cfg.Mode == "" {
		cfg.Mode = "mcp"
	}
	if cfg.Quantity == 0 {
		cfg.Quantity = 1
	}
	if cfg.BurstSize == 0 {
		cfg.BurstSize = 10
	}
	if cfg.PollIntervalMs == 0 {
		cfg.PollIntervalMs = 100
	}
	if cfg.PrefireOffsetMs == 0 {
		cfg.PrefireOffsetMs = -500
	}
	if cfg.DeadlineMs == 0 {
		cfg.DeadlineMs = 3000
	}
	if cfg.GasLimit == 0 {
		cfg.GasLimit = 300000
	}
	if cfg.KeysFile == "" {
		cfg.KeysFile = "keys.txt"
	}
	if cfg.WalletsFile == "" {
		cfg.WalletsFile = "wallets.txt"
	}
	if cfg.HTTPTimeoutMs == 0 {
		cfg.HTTPTimeoutMs = 8000
	}
	if cfg.MaxIdleConns == 0 {
		cfg.MaxIdleConns = 2000
	}
	if cfg.MaxIdleConnsPerHost == 0 {
		cfg.MaxIdleConnsPerHost = 500
	}
	if cfg.IdleConnTimeoutSec == 0 {
		cfg.IdleConnTimeoutSec = 90
	}
	if cfg.RPCTimeoutMs == 0 {
		cfg.RPCTimeoutMs = 10000
	}
	if cfg.LogBodyChars == 0 {
		cfg.LogBodyChars = 800
	}
	// Миграция legacy rpc_url → rpc_urls
	if len(cfg.RPCURLs) == 0 && cfg.RPCURL != "" {
		cfg.RPCURLs = []string{cfg.RPCURL}
	}
	if cfg.RPCPrewarmCount == 0 {
		cfg.RPCPrewarmCount = 2 // 2 probe per сессия per RPC (достаточно для TCP+keep-alive)
	}

	// Hybrid defaults
	if cfg.PrefetchLeadMs == 0 {
		cfg.PrefetchLeadMs = 5000 // 5с до T0
	}
	if cfg.PrefetchHoldMs == 0 {
		cfg.PrefetchHoldMs = 2000 // +2с после T0
	}
	// Normal mode по умолчанию — 1 lane per transport (zyper's default)
	if cfg.PrefetchRestLanes == 0 {
		cfg.PrefetchRestLanes = 1
	}
	if cfg.PrefetchMcpLanes == 0 {
		cfg.PrefetchMcpLanes = 1
	}
	if cfg.PrefetchGqlLanes == 0 {
		cfg.PrefetchGqlLanes = 1
	}
	if cfg.FallbackDelayMs == 0 {
		cfg.FallbackDelayMs = 500 // T+500мс
	}
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func prewarm(cfg *Config) {
	// DNS prefetch — резолвим IP'шники до первого запроса
	prefetchDNS()

	if len(osClients) == 0 {
		log.Printf("[prewarm] skip: no osClients initialized")
		return
	}

	// Прогреваем КАЖДЫЙ http.Client из пула отдельно.
	// Каждый клиент — отдельный Transport → отдельный HTTP/2 conn к каждому хосту.
	// Итого: len(osClients) × len(hosts) × probes реальных TCP+TLS открытий.
	//
	// probes=2 достаточно: первый ставит TCP+TLS+h2, второй подтверждает keep-alive.
	hosts := []string{
		"https://api.opensea.io/api/v2/chains",
		"https://mcp.opensea.io/mcp",
		"https://gql.opensea.io/graphql",
	}
	probes := 2

	var wg sync.WaitGroup
	for clientIdx, c := range osClients {
		for _, url := range hosts {
			for i := 0; i < probes; i++ {
				wg.Add(1)
				go func(client *http.Client, u string, cIdx, probe int) {
					defer wg.Done()
					// Stagger: разные клиенты × разные probe'ы, чтобы не ловить WAF spike
					time.Sleep(time.Duration((cIdx*5+probe*15)%100) * time.Millisecond)
					req, _ := http.NewRequest("GET", u, nil)
					if resp, err := client.Do(req); err == nil {
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
					}
				}(c, url, clientIdx, i)
			}
		}
	}
	wg.Wait()
	totalConns := len(osClients) * len(hosts)
	log.Printf("[prewarm] %d warm HTTP/2 conns to OS endpoints (%d clients × %d hosts, %d probes each)",
		totalConns, len(osClients), len(hosts), probes)
}

/*
───────────────────────────────────────────────────────────────────────────
Пример config.yaml:
───────────────────────────────────────────────────────────────────────────

# ─── ЦЕЛЬ ────────────────────────────────────────────────────────────────
slug: "frenzz-"
target_time_ms: 1795892400000       # UTC unix ms (seconds × 1000)
quantity: 1

# ─── ЦЕПОЧКА ─────────────────────────────────────────────────────────────
rpc_url: "https://lb.drpc.live/robinhood/<твой_ключ>"
chain_id: 4663

# ─── ФАЙЛЫ ───────────────────────────────────────────────────────────────
keys_file: keys.txt
wallets_file: wallets.txt
log_file: run.log                    # пусто = только stdout

# ─── POLL МОДЕЛЬ ─────────────────────────────────────────────────────────
mode: mcp                            # rest | mcp | both
burst_size: 10                       # сколько параллельных запросов на один tick
poll_interval_ms: 100                # каждые 100мс — новый burst
prefire_offset_ms: -500              # старт ЗА 500мс до target
deadline_ms: 3000                    # стоп через 3 сек ПОСЛЕ target

# Матчасть:
#   burst×(prefire+deadline)/interval = общее число запросов на кошелёк
#   10 × 3500 / 100 = 350 запросов максимум
#   Если первый OK voucher приходит в T+100мс — делаем ~60 и останавливаемся

# ─── HTTP ────────────────────────────────────────────────────────────────
http_timeout_ms: 8000
max_idle_conns: 2000
max_idle_conns_per_host: 500
idle_conn_timeout_sec: 90
rpc_timeout_ms: 10000

# ─── TX ──────────────────────────────────────────────────────────────────
max_fee_gwei: 2.0
tip_gwei: 0.1
gas_limit: 250000
max_price_eth: 0                     # 0 для free mint

# ─── DEBUG ───────────────────────────────────────────────────────────────
log_body_chars: 200

───────────────────────────────────────────────────────────────────────────
Перед запуском на Linux:
   ulimit -n 65535
───────────────────────────────────────────────────────────────────────────
*/
