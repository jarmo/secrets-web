package middleware

import (
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jarmo/secrets-web/v6/internal/diagnostics"
)

// AuthLimiter bounds expensive work after parsing a bounded request body.
// A reverse proxy should additionally limit requests and connections.
type AuthLimiter struct {
	mu          sync.Mutex
	clients     map[string]authWindow
	active      int
	maxAttempts int
}

type authWindow struct {
	start    time.Time
	attempts int
	active   int
}

const (
	authWindowDuration    = time.Minute
	authMaxAttempts       = 20
	authMaxClients        = 10000
	authMaxConcurrent     = 4
	authMaxPeerConcurrent = 2
	authLimiterKey        = "authenticationWorkLimiter"
	authAcquiredKey       = "authenticationWorkAcquired"
)

func NewAuthLimiter() *AuthLimiter {
	return &AuthLimiter{clients: make(map[string]authWindow), maxAttempts: authMaxAttempts}
}

// AuthPeer uses Gin's explicitly configured trusted proxy policy. Aggregate
// IPv6 clients by /64 so rotating interface identifiers cannot bypass limits.
func AuthPeer(c *gin.Context) string {
	ip, err := netip.ParseAddr(c.ClientIP())
	if err != nil {
		return "unknown"
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

// Limit installs the work limiter, without reserving any capacity while a
// client is sending its body. The handler calls AcquireAuth after validation.
func (limiter *AuthLimiter) Limit() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(authLimiterKey, limiter)
		defer func() {
			if peer, ok := c.Get(authAcquiredKey); ok {
				limiter.release(peer.(string))
			}
		}()
		c.Next()
	}
}

func AcquireAuth(c *gin.Context) bool {
	if _, acquired := c.Get(authAcquiredKey); acquired {
		return true
	}
	value, ok := c.Get(authLimiterKey)
	if !ok { // Handlers must be registered with Limit; fail closed if omitted.
		c.AbortWithStatus(http.StatusInternalServerError)
		return false
	}
	limiter := value.(*AuthLimiter)
	peer := AuthPeer(c)
	reason, retry := limiter.acquire(peer, time.Now())
	if reason != "" {
		diagnostics.Reason(c, reason)
		c.Header("Retry-After", strconv.Itoa(retry))
		c.AbortWithStatus(http.StatusTooManyRequests)
		return false
	}
	c.Set(authAcquiredKey, peer)
	return true
}

func (limiter *AuthLimiter) acquire(peer string, now time.Time) (string, int) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	entry, found := limiter.clients[peer]
	if !found || now.Sub(entry.start) >= authWindowDuration {
		if !found && len(limiter.clients) >= authMaxClients {
			for key, existing := range limiter.clients {
				if existing.active == 0 && now.Sub(existing.start) >= authWindowDuration {
					delete(limiter.clients, key)
				}
			}
			if len(limiter.clients) >= authMaxClients {
				return "auth_limiter_capacity", 1
			}
		}
		entry = authWindow{start: now, active: entry.active}
	}
	if entry.attempts >= limiter.maxAttempts {
		return "auth_rate_limited", int(authWindowDuration.Seconds()-now.Sub(entry.start).Seconds()) + 1
	}
	if limiter.active >= authMaxConcurrent || entry.active >= authMaxPeerConcurrent {
		return "auth_concurrency_limited", 1
	}
	entry.active++
	entry.attempts++
	limiter.active++
	limiter.clients[peer] = entry
	return "", 0
}

func (limiter *AuthLimiter) release(peer string) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	entry := limiter.clients[peer]
	entry.active--
	limiter.active--
	limiter.clients[peer] = entry
}
