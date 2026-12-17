package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// JournalWriter emits systemd journald priority prefixes (<N>) when running under systemd
// (detected via INVOCATION_ID or JOURNAL_STREAM) so journald indexes severity cleanly while
// retaining structured JSON bodies.
type JournalWriter struct {
	out       io.Writer
	isJournal bool
}

// NewJournalLogger builds a structured JSON logger suitable for systemd journald and CLI runs.
func NewJournalLogger(level slog.Level, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stderr
	}
	inJournal := os.Getenv("JOURNAL_STREAM") != "" || os.Getenv("INVOCATION_ID") != ""
	jw := &JournalWriter{out: out, isJournal: inJournal}
	handler := slog.NewJSONHandler(jw, &slog.HandlerOptions{
		Level: level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Value = slog.StringValue(a.Value.Time().UTC().Format("2006-01-02T15:04:05.000Z"))
			}
			// Never log sensitive fields even accidentally.
			lower := strings.ToLower(a.Key)
			if strings.Contains(lower, "token") || strings.Contains(lower, "private_key") || strings.Contains(lower, "machine_id_raw") {
				a.Value = slog.StringValue("[REDACTED]")
			}
			return a
		},
	})
	return slog.New(&journalHandler{inner: handler, w: jw}).With("service", "kavach-agent")
}

func (j *JournalWriter) Write(p []byte) (int, error) {
	return j.out.Write(p)
}

type journalHandler struct {
	inner slog.Handler
	w     *JournalWriter
}

func (h *journalHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.inner.Enabled(ctx, l)
}

func (h *journalHandler) Handle(ctx context.Context, r slog.Record) error {
	if h.w.isJournal {
		prio := syslogPriority(r.Level)
		if _, err := fmt.Fprintf(h.w.out, "<%d>", prio); err != nil {
			return err
		}
	}
	return h.inner.Handle(ctx, r)
}

func (h *journalHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &journalHandler{inner: h.inner.WithAttrs(attrs), w: h.w}
}

func (h *journalHandler) WithGroup(name string) slog.Handler {
	return &journalHandler{inner: h.inner.WithGroup(name), w: h.w}
}

func syslogPriority(l slog.Level) int {
	switch {
	case l >= slog.LevelError:
		return 3 // err
	case l >= slog.LevelWarn:
		return 4 // warning
	case l >= slog.LevelInfo:
		return 6 // info
	default:
		return 7 // debug
	}
}

// ParseLevel converts a string log level into slog.Level.
func ParseLevel(raw string) slog.Level {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "DEBUG":
		return slog.LevelDebug
	case "WARN", "WARNING":
		return slog.LevelWarn
	case "ERROR":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
