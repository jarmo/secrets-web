package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestAuthLimiterPeerAndGlobalCapacity(t *testing.T) {
	limiter := NewAuthLimiter()
	now := time.Now()
	for i := 0; i < authMaxPeerConcurrent; i++ {
		if reason, _ := limiter.acquire("a", now); reason != "" {
			t.Fatal(reason)
		}
	}
	if reason, _ := limiter.acquire("a", now); reason != "auth_concurrency_limited" {
		t.Fatal("Peer limit not enforced", reason)
	}
	for i := 0; i < authMaxPeerConcurrent; i++ {
		if reason, _ := limiter.acquire("b", now); reason != "" {
			t.Fatal(reason)
		}
	}
	if reason, _ := limiter.acquire("c", now); reason != "auth_concurrency_limited" {
		t.Fatal("Global limit not enforced", reason)
	}
	if limiter.clients["a"].attempts != authMaxPeerConcurrent || limiter.clients["c"].attempts != 0 {
		t.Fatal("Rejected concurrency consumed an attempt")
	}
	limiter.release("a")
	if reason, _ := limiter.acquire("c", now); reason != "" {
		t.Fatal("Other client blocked after release", reason)
	}
	limiter.release("b")
	// Keep active work accounted for across the rate-window boundary.
	if reason, _ := limiter.acquire("b", now.Add(authWindowDuration)); reason != "" {
		t.Fatal(reason)
	}
	if limiter.clients["b"].active != authMaxPeerConcurrent {
		t.Fatal("Active work lost at rollover")
	}
}

func TestTrustedProxySeparatesClientsAndGroupsIPv6(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.TrustedPlatform = ""
	r.RemoteIPHeaders = []string{"X-Forwarded-For"}
	if err := r.SetTrustedProxies([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	r.POST("/login", NewAuthLimiter().Limit(), func(c *gin.Context) {
		if AcquireAuth(c) {
			c.String(http.StatusOK, AuthPeer(c))
		}
	})
	request := func(peer, forwarded string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/login", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", forwarded)
		res := httptest.NewRecorder()
		r.ServeHTTP(res, req)
		return res
	}
	for i := 0; i < authMaxAttempts; i++ {
		if res := request("127.0.0.1:1234", "198.51.100.1"); res.Code != http.StatusOK {
			t.Fatal(res.Code)
		}
	}
	if res := request("127.0.0.1:1234", "198.51.100.1"); res.Code != http.StatusTooManyRequests {
		t.Fatal("First client not limited", res.Code)
	}
	if res := request("127.0.0.1:1234", "198.51.100.2"); res.Code != http.StatusOK || res.Body.String() != "198.51.100.2" {
		t.Fatal("Other proxy client blocked", res.Code)
	}
	if res := request("203.0.113.1:1234", "198.51.100.2"); res.Body.String() != "203.0.113.1" {
		t.Fatal("Untrusted forwarded address accepted")
	}
	for _, addr := range []string{"2001:db8:abcd:1::1", "2001:db8:abcd:1::99"} {
		if res := request("127.0.0.1:1234", addr); res.Body.String() != "2001:db8:abcd:1::/64" {
			t.Fatal("IPv6 prefix not grouped", res.Body.String())
		}
	}
}
