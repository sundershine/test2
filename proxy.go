// Proxy pool only for GraphQL lane. REST/MCP идут direct (как у zyper'а).
//
// Форматы прокси в proxy_file (одна строка — одна прокся):
//   ip:port
//   ip:port:user:pass
//   http://user:pass@ip:port
//   socks5://user:pass@ip:port

package main

import (
	"crypto/tls"
	"fmt"
	"log"
	mrand "math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// gqlProxyClients — пул HTTP клиентов, каждый привязан к одной прокси.
// Для GraphQL запросов выбираем случайную проксю из пула.
// Если пул пустой — используем общий httpClient (direct).
var gqlProxyClients []*http.Client

// initGraphQLProxies — читает proxy_file, создаёт client per proxy.
// Вызывается после initHTTPClient в main.
func initGraphQLProxies(cfg *Config) {
	if cfg.ProxyFile == "" {
		return
	}
	proxies, err := readLines(cfg.ProxyFile)
	if err != nil {
		return
	}
	for _, line := range proxies {
		proxyURL, err := parseProxyURL(strings.TrimSpace(line))
		if err != nil {
			continue
		}
		t := &http.Transport{
			Proxy:                 http.ProxyURL(proxyURL),
			MaxIdleConns:          cfg.MaxIdleConns,
			MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
			IdleConnTimeout:       time.Duration(cfg.IdleConnTimeoutSec) * time.Second,
			ForceAttemptHTTP2:     true,
			DisableCompression:    false,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 0,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: false},
		}
		_ = http2.ConfigureTransport(t)
		gqlProxyClients = append(gqlProxyClients, &http.Client{
			Timeout:   time.Duration(cfg.HTTPTimeoutMs) * time.Millisecond,
			Transport: t,
		})
	}
	if len(gqlProxyClients) > 0 {
		log.Printf("[proxy] loaded %d GraphQL proxies", len(gqlProxyClients))
	}
}

// pickGQLClient — случайный выбор клиента для GraphQL запроса.
// Если прокси-пул не настроен — берём из osClients (round-robin,
// каждый клиент = свой TCP к gql.opensea.io), не из singleton httpClient.
func pickGQLClient() *http.Client {
	if len(gqlProxyClients) == 0 {
		return pickHTTPClient()
	}
	return gqlProxyClients[mrand.Intn(len(gqlProxyClients))]
}

// parseProxyURL — парсит строку прокси в URL.
// Поддерживает:
//
//	ip:port
//	ip:port:user:pass
//	http://user:pass@ip:port
//	socks5://user:pass@ip:port
func parseProxyURL(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty proxy")
	}
	// URL-формат с схемой
	if strings.Contains(s, "://") {
		return url.Parse(s)
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		// ip:port
		return url.Parse(fmt.Sprintf("http://%s:%s", parts[0], parts[1]))
	case 4:
		// ip:port:user:pass
		return url.Parse(fmt.Sprintf("http://%s:%s@%s:%s", parts[2], parts[3], parts[0], parts[1]))
	default:
		return nil, fmt.Errorf("unsupported proxy format: %s", s)
	}
}
