package camera

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestDaguEncryptAndLogin(t *testing.T) {
	if testing.Short() || os.Getenv("DAGU_LIVE_TEST") == "" {
		t.Skip("skipping live Dagu cloud test; set DAGU_LIVE_TEST=1 to run")
	}
	mgr := NewDaguManager("15291472514", "wm10050817")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	token, err := mgr.GetToken(ctx)
	if err != nil {
		t.Fatalf("GetToken failed: %v", err)
	}
	if token == "" {
		t.Fatal("empty token received")
	}
	t.Logf("Got token successfully: %s...", token[:20])
}

func TestDaguAcquireStreamAndRelease(t *testing.T) {
	if testing.Short() || os.Getenv("DAGU_LIVE_TEST") == "" {
		t.Skip("skipping live Dagu cloud stream test; set DAGU_LIVE_TEST=1 to run")
	}
	mgr := NewDaguManager("15291472514", "wm10050817")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sn := "6912200023929742"
	addr, err := mgr.AcquireStream(ctx, sn, 1)
	if err != nil {
		t.Fatalf("AcquireStream failed: %v", err)
	}
	t.Logf("Acquired stream address: %s", addr)
	if addr == "" {
		t.Fatal("expected non-empty stream address")
	}

	// Release stream
	mgr.ReleaseStream(sn)
}

func TestDaguAcquireStreamOfflineCleanup(t *testing.T) {
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var msg map[string]any
			if err := conn.ReadJSON(&msg); err != nil {
				return
			}
			// Respond with device offline status (code=200, state=90, status=0, bat=0) and no videoaddr.
			_ = conn.WriteJSON(map[string]any{
				"code":  200,
				"state": 90,
				"data": []map[string]any{
					{
						"sn":     "6912200023929742",
						"ser":    "ls3.daguipc.com",
						"sv":     "",
						"port":   7750,
						"status": 0,
						"bat":    0,
					},
				},
			})
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial mock ws: %v", err)
	}
	defer conn.Close()

	mgr := NewDaguManager("15291472514", "test-pass")
	defer mgr.Close()

	mgr.mu.Lock()
	mgr.accessToken = "mock-token"
	mgr.tokenExpiry = time.Now().Add(time.Hour)
	mgr.mu.Unlock()

	mgr.wsLock.Lock()
	mgr.wsConn = conn
	mgr.subscribed["6912200023929742"] = true
	mgr.wsLock.Unlock()

	go mgr.readLoop(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	sn := "6912200023929742"
	addr, err := mgr.AcquireStream(ctx, sn, 1)
	if err == nil {
		t.Fatalf("expected AcquireStream error, got addr=%q", addr)
	}

	if mgr.HasActiveSession(sn) {
		t.Fatalf("expected failed session to be cleaned up, but HasActiveSession(%s) is true", sn)
	}

	mgr.sessionsMu.Lock()
	_, leaked := mgr.sessions[sn]
	mgr.sessionsMu.Unlock()
	if leaked {
		t.Fatalf("expected no leaked session entry in mgr.sessions[%s]", sn)
	}

	mgr.deviceStatusMu.Lock()
	status, ok := mgr.deviceStatus[sn]
	mgr.deviceStatusMu.Unlock()
	if !ok || status != 0 {
		t.Fatalf("expected deviceStatus[%s]=0 (ok=true), got status=%d ok=%v", sn, status, ok)
	}
}
