// Hybrid pre-fetch + polling + block guard orchestrator.
//
// Модель:
//
//	T - PrefetchLeadMs : старт 3 параллельных long-poll'а (REST + MCP + GraphQL)
//	                     OS сервер держит запрос до открытия стадии и отдаёт voucher
//	T0                 : stage открылся — voucher возвращается, prefetch WINNER
//	parallel           : blockGuard watcher ждёт пока blockTime на RH chain >= phaseStart
//	T + FallbackMs     : если prefetch не отдал voucher → burst polling (старый путь)
//	voucher + guard    : → broadcast
//
// Fallback polling — safety net если OS откажется отдавать voucher до T0.

package main

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
)

// ─── GRAPHQL LANE ────────────────────────────────────────────────────────

var firstGQLDumped sync.Once

// fetchGraphQL — третий voucher transport через gql.opensea.io.
// Если включён proxy_file — берёт случайную проксю из пула (zyper модель:
// прокси ТОЛЬКО для GraphQL, REST/MCP идут direct).
func fetchGraphQL(ctx context.Context, cfg *Config, apiKey, minter string) (*MintAction, error) {
	start := time.Now()

	query := `mutation CreateMintTransaction($address: String!, $slug: String!, $quantity: Int!) {
		createMintTransactionV2(input: {address: $address, collectionSlug: $slug, quantity: $quantity}) {
			transaction { to data value }
		}
	}`
	reqBody, _ := json.Marshal(map[string]interface{}{
		"query": query,
		"variables": map[string]interface{}{
			"address":  minter,
			"slug":     cfg.Slug,
			"quantity": cfg.Quantity,
		},
	})

	req, _ := http.NewRequestWithContext(ctx, "POST", "https://gql.opensea.io/graphql", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json")

	// Прокси pool для GQL (если есть) — случайная per request
	client := pickGQLClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gql http: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("gql %d: %s", resp.StatusCode, truncate(string(body), cfg.LogBodyChars))
	}

	var r struct {
		Data struct {
			CreateMintTransactionV2 struct {
				Transaction struct {
					To    string `json:"to"`
					Value string `json:"value"`
					Data  string `json:"data"`
				} `json:"transaction"`
			} `json:"createMintTransactionV2"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("gql decode: %w body=%s", err, truncate(string(body), cfg.LogBodyChars))
	}
	if len(r.Errors) > 0 {
		return nil, fmt.Errorf("gql err: %s", r.Errors[0].Message)
	}
	tx := r.Data.CreateMintTransactionV2.Transaction
	if tx.To == "" {
		return nil, fmt.Errorf("gql empty transaction, body=%s", truncate(string(body), 300))
	}
	a, err := parseMintAction(tx.To, tx.Value, tx.Data)
	if err != nil {
		return nil, fmt.Errorf("gql parse: %w", err)
	}
	a.Source = "gql"
	a.Elapsed = time.Since(start)

	firstGQLDumped.Do(func() {
		log.Printf("[gql-shape] FIRST SUCCESS body=%s", truncate(string(body), 800))
	})
	return a, nil
}

// ─── PRE-FETCH LONG-POLL ─────────────────────────────────────────────────

// prefetchVoucher — запускает N параллельных long-poll'ов на транспорт.
// Normal mode: 1+1+1 = 3 lanes. Hedge: 10+10+10 = 30 lanes.
//
// Таймаут = от вызова до T0 + PrefetchHoldMs. Первый valid voucher забирает race.
func prefetchVoucher(cfg *Config, minter string, keyBase int, logPrefix string) (*MintAction, error) {
	target := time.UnixMilli(cfg.TargetTimeMs)
	deadline := target.Add(time.Duration(cfg.PrefetchHoldMs) * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	// План: {transport: N_lanes}
	plan := []struct {
		transport string
		lanes     int
	}{
		{"rest", cfg.PrefetchRestLanes},
		{"mcp", cfg.PrefetchMcpLanes},
		{"gql", cfg.PrefetchGqlLanes},
	}
	totalLanes := 0
	for _, p := range plan {
		totalLanes += p.lanes
	}
	if totalLanes == 0 {
		return nil, fmt.Errorf("no prefetch lanes configured")
	}

	winner := make(chan *MintAction, totalLanes)
	errs := make(chan error, totalLanes)

	launchedAt := time.Now()
	startDelta := time.Until(target)
	log.Printf("%s prefetch start rest=%d mcp=%d gql=%d (total=%d) startDelta=%s holdUntil=T+%s",
		logPrefix, cfg.PrefetchRestLanes, cfg.PrefetchMcpLanes, cfg.PrefetchGqlLanes,
		totalLanes, startDelta, time.Duration(cfg.PrefetchHoldMs)*time.Millisecond)

	keyOffset := 0
	for _, p := range plan {
		for j := 0; j < p.lanes; j++ {
			keyIdx := keyBase + keyOffset
			keyOffset++
			apiKey := cfg.apiKeys[keyIdx%len(cfg.apiKeys)]
			go func(transport string, apiKey string, keyIdx int, laneIdx int) {
				var a *MintAction
				var err error
				switch transport {
				case "rest":
					a, err = fetchREST(ctx, cfg, apiKey, minter)
				case "mcp":
					a, err = fetchMCP(ctx, cfg, apiKey, minter)
				case "gql":
					a, err = fetchGraphQL(ctx, cfg, apiKey, minter)
				}
				if err != nil {
					if ctx.Err() == nil {
						log.Printf("%s prefetch %s lane=%d key=%d FAIL: %s",
							logPrefix, transport, laneIdx, keyIdx, err)
					}
					errs <- err
					return
				}
				a.KeyIdx = keyIdx
				a.TickIdx = -1 // маркер: prefetch, не polling
				log.Printf("%s prefetch %s lane=%d key=%d OK %s value=%s startDelta=%s",
					logPrefix, transport, laneIdx, keyIdx, a.Elapsed, a.Value,
					time.Until(target).Round(time.Millisecond))
				winner <- a
			}(p.transport, apiKey, keyIdx, j)
		}
	}

	errCount := 0
	for {
		select {
		case a := <-winner:
			log.Printf("%s prefetch WINNER %s key=%d elapsed-from-launch=%s",
				logPrefix, a.Source, a.KeyIdx, time.Since(launchedAt))
			cancel()
			return a, nil
		case <-errs:
			errCount++
			if errCount >= totalLanes {
				return nil, fmt.Errorf("all %d prefetch lanes failed", totalLanes)
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("prefetch deadline (%s)", ctx.Err())
		}
	}
}

// ─── BLOCK GUARD ─────────────────────────────────────────────────────────
//
// Shared singleton: один goroutine опрашивает sequencer ~10 req/sec
// и broadcast'ит релиз всем кошелькам. Было: N кошельков × 10 rps =
// легко упираемся в rate limit sequencer'а (≈70 rps) при 7+ кошельках,
// и тот же endpoint нужен для broadcast'а tx.

var (
	blockGuardOnce    sync.Once
	blockGuardChan    chan struct{}
	blockGuardErrText string
)

// blockGuardReleased возвращает канал, который закроется когда latest block.timestamp >= PhaseStart.
// Запускает shared polling goroutine при первом вызове.
func blockGuardReleased(cfg *Config) (<-chan struct{}, string) {
	blockGuardOnce.Do(func() {
		blockGuardChan = make(chan struct{})
		go runSharedBlockGuard(cfg)
	})
	return blockGuardChan, blockGuardErrText
}

func runSharedBlockGuard(cfg *Config) {
	defer close(blockGuardChan)

	if cfg.PhaseStartUnix == 0 || !cfg.BlockGuardEnabled {
		return
	}

	rpcURL := cfg.BlockGuardRPC
	if rpcURL == "" && len(cfg.RPCURLs) > 0 {
		rpcURL = cfg.RPCURLs[0]
	}
	if rpcURL == "" {
		blockGuardErrText = "block guard: no RPC URL"
		return
	}

	pollMs := cfg.BlockGuardPollMs
	if pollMs == 0 {
		pollMs = 100
	}

	// Активируем polling только за 1.5с до PhaseStart (а не с момента запуска)
	phaseStart := time.Unix(cfg.PhaseStartUnix, 0)
	if wait := time.Until(phaseStart.Add(-1500 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}

	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(cfg.DeadlineMs+10000)*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(cfg.DeadlineMs+30000)*time.Millisecond)
	defer cancel()

	target := cfg.PhaseStartUnix
	ticker := time.NewTicker(time.Duration(pollMs) * time.Millisecond)
	defer ticker.Stop()

	payload, _ := stdjson.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "eth_getBlockByNumber",
		"params":  []interface{}{"latest", false},
	})

	start := time.Now()
	log.Printf("[block-guard] shared polling start rpc=%s pollMs=%d phaseStart=%d",
		shortRPC(rpcURL), pollMs, target)

	for {
		select {
		case <-ctx.Done():
			blockGuardErrText = "block guard timeout"
			return
		case <-ticker.C:
			raw, err := rpcPost(ctx, cfg, rpcURL, payload)
			if err != nil {
				continue
			}
			var r struct {
				Result struct {
					Number    string `json:"number"`
					Timestamp string `json:"timestamp"`
				} `json:"result"`
			}
			if err := stdjson.Unmarshal(raw, &r); err != nil {
				continue
			}
			tsHex := strings.TrimPrefix(r.Result.Timestamp, "0x")
			ts, _ := new(big.Int).SetString(tsHex, 16)
			if ts == nil {
				continue
			}
			blockTime := ts.Int64()
			if blockTime >= target {
				blockNumHex := strings.TrimPrefix(r.Result.Number, "0x")
				blockNum, _ := new(big.Int).SetString(blockNumHex, 16)
				log.Printf("[block-guard] RELEASED block=%d blockTime=%d phaseStart=%d waited=%s",
					blockNum, blockTime, target, time.Since(start))
				return
			}
		}
	}
}

// ─── HYBRID ORCHESTRATOR ─────────────────────────────────────────────────

// hybridMintWallet — orchestration для одного кошелька:
//  1. T-PrefetchLeadMs: 3 параллельных prefetch long-poll'а
//  2. T-1s: block guard start
//  3. T+FallbackDelayMs: burst polling fallback (если prefetch не успел)
//  4. voucher + block guard release → broadcast
func hybridMintWallet(cfg *Config, walletIdx int, privKey string, nonce uint64) {
	key, err := crypto.HexToECDSA(strings.TrimPrefix(privKey, "0x"))
	if err != nil {
		log.Printf("[wallet%d] bad private key: %v", walletIdx, err)
		return
	}
	minter := crypto.PubkeyToAddress(key.PublicKey).Hex()
	short := minter[:6] + ".." + minter[len(minter)-4:]
	logPrefix := fmt.Sprintf("[%s]", short)

	skeleton, err := prepareSkeleton(cfg, privKey, nonce)
	if err != nil {
		log.Printf("%s skeleton fail: %v", logPrefix, err)
		return
	}

	target := time.UnixMilli(cfg.TargetTimeMs)

	// Отсек ключей для кошелька: с запасом на prefetch lanes + polling ticks
	totalMs := (-cfg.PrefireOffsetMs) + cfg.DeadlineMs
	maxTicks := totalMs/cfg.PollIntervalMs + 2
	restBurst, mcpBurst, gqlBurst := effectiveBursts(cfg)
	totalBurstPerTick := restBurst + mcpBurst + gqlBurst
	if totalBurstPerTick == 0 {
		totalBurstPerTick = 3
	}
	// Запас = все prefetch lanes + буфер
	prefetchReserve := cfg.PrefetchRestLanes + cfg.PrefetchMcpLanes + cfg.PrefetchGqlLanes + 10
	keyBase := walletIdx * (maxTicks*totalBurstPerTick + prefetchReserve)

	// ── Prefetch
	// voucherChan — буфер=2: prefetch + fallback могут оба успеть положить,
	// но потребитель читает только первый (select на одном <-voucherChan).
	voucherChan := make(chan *MintAction, 2)
	prefetchDone := make(chan *MintAction, 1) // отдельный сигнал "prefetch вернулся с ваучером"
	prefetchStartAt := target.Add(-time.Duration(cfg.PrefetchLeadMs) * time.Millisecond)
	go func() {
		if wait := time.Until(prefetchStartAt); wait > 0 {
			time.Sleep(wait)
		}
		a, err := prefetchVoucher(cfg, minter, keyBase, logPrefix)
		if err != nil {
			log.Printf("%s prefetch failed: %v", logPrefix, err)
			close(prefetchDone) // сигнал fallback'у что prefetch сдох, можно начинать
			return
		}
		prefetchDone <- a
		close(prefetchDone)
		voucherChan <- a
	}()

	// ── Fallback polling (burst)
	// Запускается только если prefetch НЕ вернул ваучер к T+FallbackDelayMs.
	// Проверка через prefetchDone (отдельный сигнал), не через voucherChan —
	// иначе была гонка: fallback мог "украсть" ваучер у основного select'а.
	go func() {
		fallbackAt := target.Add(time.Duration(cfg.FallbackDelayMs) * time.Millisecond)
		if wait := time.Until(fallbackAt); wait > 0 {
			time.Sleep(wait)
		}
		// Prefetch уже вернулся с ваучером?
		select {
		case a, ok := <-prefetchDone:
			if ok && a != nil {
				// Prefetch победил — fallback не нужен
				return
			}
			// prefetchDone закрыт без значения = prefetch сдох, начинаем fallback
		default:
			// Prefetch ещё крутится — тоже начинаем fallback (параллельно)
		}
		log.Printf("%s fallback polling start (prefetch no voucher by T+%dms)",
			logPrefix, cfg.FallbackDelayMs)
		a, err := pollForVoucher(cfg, minter, keyBase+prefetchReserve, logPrefix)
		if err != nil {
			log.Printf("%s fallback poll failed: %v", logPrefix, err)
			return
		}
		voucherChan <- a
	}()

	// ── Block guard (shared, один на процесс — см. runSharedBlockGuard)
	guardReleased, _ := blockGuardReleased(cfg)

	// ── Собираем
	deadline := target.Add(time.Duration(cfg.DeadlineMs) * time.Millisecond)
	deadlineChan := time.After(time.Until(deadline))

	var action *MintAction
	select {
	case a := <-voucherChan:
		action = a
	case <-deadlineChan:
		log.Printf("%s FAIL: no voucher before deadline", logPrefix)
		return
	}

	log.Printf("%s VOUCHER source=%s key=%d tick=%d elapsed=%s value=%s",
		logPrefix, action.Source, action.KeyIdx, action.TickIdx, action.Elapsed, action.Value)

	if cfg.MaxPriceEth > 0 {
		maxWei := big.NewInt(int64(cfg.MaxPriceEth * 1e18))
		if action.Value.Cmp(maxWei) > 0 {
			log.Printf("%s ABORT: value %s > max %s", logPrefix, action.Value, maxWei)
			return
		}
	}

	// Ждём block guard
	if cfg.BlockGuardEnabled && cfg.PhaseStartUnix > 0 {
		log.Printf("%s voucher ready, waiting for block guard...", logPrefix)
		select {
		case <-guardReleased:
		case <-deadlineChan:
			log.Printf("%s block guard didn't release before deadline, broadcasting anyway", logPrefix)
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
