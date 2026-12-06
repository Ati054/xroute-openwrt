package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/settings"
)

type sourceRefreshRequest struct {
	source    string
	signature string
	ticket    string
}

const ManualRefreshSources = "@manual"

func matchesRefreshSource(source settings.Subscription, id string) bool {
	return id == "*" || id == source.ID || id == ManualRefreshSources && source.Kind == "manual"
}

func ValidRefreshTicket(ticket string) bool {
	_, err := hex.DecodeString(ticket)
	return len(ticket) == 32 && err == nil && strings.ToLower(ticket) == ticket
}

func refreshSignature(sources []settings.Subscription, id string) (string, error) {
	selected := sources
	if id != "*" {
		var err error
		selected, err = selectedSources(sources, id)
		if err != nil {
			return "", err
		}
	}
	body, err := json.Marshal(selected)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(body)
	return hex.EncodeToString(hash[:]), nil
}

func refreshAcceptance(sources []settings.Subscription, id, signature string) reloadResult {
	current, err := refreshSignature(sources, id)
	if err != nil || signature == "" || current != signature {
		return reloadResult{Status: "pending"}
	}
	return reloadResult{Status: "applied"}
}

// Wait for the daemon to accept the committed source settings. A request sent
// while the previous instance is stopping must not disappear during startup.
func RequestRefresh(ctx context.Context, paths Paths, sources []settings.Subscription, id, ticket string) error {
	signature, err := refreshSignature(sources, id)
	if err != nil {
		return err
	}
	for {
		if ctx.Err() != nil {
			return errors.New("subscription service did not become ready")
		}
		result, err := sendRefresh(ctx, paths, sourceRefreshRequest{id, signature, ticket})
		if err == nil && result.Status == "applied" {
			return nil
		}
		if err == nil && result.Status != "pending" {
			return errors.New(result.Error)
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("subscription service did not become ready")
		case <-timer.C:
		}
	}
}

func sendRefresh(ctx context.Context, paths Paths, request sourceRefreshRequest) (reloadResult, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(paths.RunRoot, "reload.sock"))
	if err != nil {
		return reloadResult{}, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(25 * time.Second)
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return reloadResult{}, err
	}
	message := controlMessage{Operation: "refresh", Source: request.source, Signature: request.signature, Ticket: request.ticket, Deadline: deadline}
	if err = json.NewEncoder(conn).Encode(message); err != nil {
		return reloadResult{}, err
	}
	var result reloadResult
	err = json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&result)
	return result, err
}
