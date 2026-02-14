package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

const maxProxyErrorBody = 256

func buildDialContext(remoteURL *url.URL, explicitProxyRaw string) (func(context.Context, string, string) (net.Conn, error), string, error) {
	targetAddr, err := websocketTargetAddr(remoteURL)
	if err != nil {
		return nil, "", err
	}
	directDialer := (&net.Dialer{}).DialContext
	if strings.TrimSpace(explicitProxyRaw) != "" {
		proxyURL, err := parseProxyURL(explicitProxyRaw)
		if err != nil {
			return nil, "", err
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return proxyDialContext(ctx, proxyURL, targetAddr)
		}, "forced:" + proxyURL.Redacted(), nil
	}

	envProxyURL, source, err := resolveProxyFromEnv(remoteURL)
	if err != nil {
		return nil, "", err
	}
	if envProxyURL == nil {
		return directDialer, source, nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return proxyDialContext(ctx, envProxyURL, targetAddr)
	}, source + ":" + envProxyURL.Redacted(), nil
}

func resolveProxyFromEnv(remoteURL *url.URL) (*url.URL, string, error) {
	host, port, err := hostAndPort(remoteURL)
	if err != nil {
		return nil, "", err
	}
	noProxy := firstEnv("NO_PROXY", "no_proxy")
	if noProxy != "" && inNoProxy(host, port, noProxy) {
		return nil, "direct:no_proxy", nil
	}

	var candidates []string
	switch strings.ToLower(remoteURL.Scheme) {
	case "wss":
		candidates = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}
	default:
		candidates = []string{"HTTP_PROXY", "http_proxy"}
	}
	candidates = append(candidates, "ALL_PROXY", "all_proxy")

	for _, key := range candidates {
		value := strings.TrimSpace(os.Getenv(key))
		if value == "" {
			continue
		}
		proxyURL, err := parseProxyURL(value)
		if err != nil {
			return nil, "", fmt.Errorf("invalid %s: %w", key, err)
		}
		return proxyURL, "env:" + key, nil
	}
	return nil, "direct", nil
}

func firstEnv(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

func parseProxyURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("proxy url is empty")
	}
	proxyURL, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL %q: %w", raw, err)
	}
	if proxyURL.Scheme == "" || proxyURL.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q: expected socks5://host:port, http://host:port, or https://host:port", raw)
	}
	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "http", "https":
		return proxyURL, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q in %q (supported: socks5, http, https)", proxyURL.Scheme, raw)
	}
}

func proxyDialContext(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5":
		return socks5ProxyDialContext(ctx, proxyURL, targetAddr)
	case "http", "https":
		return httpProxyDialContext(ctx, proxyURL, targetAddr)
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", proxyURL.Scheme)
	}
}

func socks5ProxyDialContext(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	proxyAddr, err := addrWithDefaultPort(proxyURL, "1080")
	if err != nil {
		return nil, err
	}
	var auth *proxy.Auth
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		auth = &proxy.Auth{
			User:     proxyURL.User.Username(),
			Password: password,
		}
	}
	socksDialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, &net.Dialer{})
	if err != nil {
		return nil, err
	}
	if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
		return ctxDialer.DialContext(ctx, "tcp", targetAddr)
	}

	type dialResult struct {
		conn net.Conn
		err  error
	}
	resultCh := make(chan dialResult, 1)
	go func() {
		conn, dialErr := socksDialer.Dial("tcp", targetAddr)
		resultCh <- dialResult{conn: conn, err: dialErr}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-resultCh:
		return result.conn, result.err
	}
}

func httpProxyDialContext(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	proxyAddr, err := addrWithDefaultPort(proxyURL, map[string]string{
		"http":  "80",
		"https": "443",
	}[strings.ToLower(proxyURL.Scheme)])
	if err != nil {
		return nil, err
	}

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer conn.SetDeadline(time.Time{})
	}

	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: proxyURL.Hostname(),
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("https proxy TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	if err := writeConnectRequest(conn, proxyURL, targetAddr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxProxyErrorBody))
		_ = resp.Body.Close()
		_ = conn.Close()
		text := strings.TrimSpace(string(bodySnippet))
		if text != "" {
			return nil, fmt.Errorf("proxy CONNECT failed: status=%s body=%q", resp.Status, text)
		}
		return nil, fmt.Errorf("proxy CONNECT failed: status=%s", resp.Status)
	}
	if reader.Buffered() > 0 {
		return &bufferedConn{Conn: conn, reader: reader}, nil
	}
	return conn, nil
}

func writeConnectRequest(conn net.Conn, proxyURL *url.URL, targetAddr string) error {
	headers := []string{
		fmt.Sprintf("CONNECT %s HTTP/1.1", targetAddr),
		fmt.Sprintf("Host: %s", targetAddr),
		"Proxy-Connection: Keep-Alive",
	}
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + password))
		headers = append(headers, "Proxy-Authorization: Basic "+token)
	}
	payload := strings.Join(headers, "\r\n") + "\r\n\r\n"
	if _, err := io.WriteString(conn, payload); err != nil {
		return fmt.Errorf("write CONNECT request: %w", err)
	}
	return nil
}

func websocketTargetAddr(remoteURL *url.URL) (string, error) {
	host, port, err := hostAndPort(remoteURL)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, port), nil
}

func hostAndPort(rawURL *url.URL) (string, string, error) {
	host := rawURL.Hostname()
	if host == "" {
		return "", "", fmt.Errorf("invalid remote url: host is empty")
	}
	port := rawURL.Port()
	if port == "" {
		switch strings.ToLower(rawURL.Scheme) {
		case "ws":
			port = "80"
		case "wss":
			port = "443"
		default:
			return "", "", fmt.Errorf("invalid remote url scheme %q", rawURL.Scheme)
		}
	}
	return host, port, nil
}

func addrWithDefaultPort(proxyURL *url.URL, defaultPort string) (string, error) {
	host := proxyURL.Hostname()
	if host == "" {
		return "", fmt.Errorf("invalid proxy URL %q: host is empty", proxyURL.Redacted())
	}
	port := proxyURL.Port()
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port), nil
}

func inNoProxy(host, port, noProxy string) bool {
	host = normalizeHost(host)
	for _, rawEntry := range strings.Split(noProxy, ",") {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		entryHost, entryPort := splitNoProxyEntry(entry)
		if entryHost == "" {
			continue
		}
		if entryPort != "" && entryPort != port {
			continue
		}
		if noProxyHostMatch(host, entryHost) {
			return true
		}
	}
	return false
}

func splitNoProxyEntry(entry string) (string, string) {
	if strings.HasPrefix(entry, "[") {
		if host, port, err := net.SplitHostPort(entry); err == nil {
			return normalizeHost(host), port
		}
	}
	if strings.Count(entry, ":") == 1 {
		if host, port, err := net.SplitHostPort(entry); err == nil {
			return normalizeHost(host), port
		}
	}
	return normalizeHost(entry), ""
}

func noProxyHostMatch(targetHost, ruleHost string) bool {
	targetHost = normalizeHost(targetHost)
	ruleHost = normalizeHost(ruleHost)
	if ruleHost == "" {
		return false
	}
	ruleIP := net.ParseIP(ruleHost)
	if ruleIP != nil {
		targetIP := net.ParseIP(targetHost)
		return targetIP != nil && ruleIP.Equal(targetIP)
	}
	if strings.HasPrefix(ruleHost, ".") {
		base := strings.TrimPrefix(ruleHost, ".")
		return targetHost == base || strings.HasSuffix(targetHost, ruleHost)
	}
	return targetHost == ruleHost
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}
