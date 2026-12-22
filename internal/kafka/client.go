// NewClient: franz-go client from config, with TLS and SASL when the env provides them, logging its own warnings and errors to log.
// Offsets are committed manually by the Consumer, so auto-commit is off.
// The only place that knows broker settings.

package kafka

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/scram"

	"cvetriage/internal/config"
)

// NewClient connects to the brokers as a member of the configured consumer
// group. The same client produces results, so one connection pool serves both.
func NewClient(cfg config.Kafka, log *slog.Logger, extra ...kgo.Opt) (*kgo.Client, error) {
	opts := []kgo.Opt{
		kgo.SeedBrokers(cfg.Brokers...),
		kgo.ConsumerGroup(cfg.Group),
		kgo.ConsumeTopics(cfg.InputTopic),
		// The Consumer commits an offset only after the outputs for that
		// record are acknowledged. Auto-commit would commit on a timer and
		// could lose a record that was fetched but not yet processed.
		kgo.DisableAutoCommit(),
		// A new consumer group starts from the oldest retained record so a
		// first start does not skip the backlog.
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		// acks=all: Redpanda acknowledges once a majority of the partition's
		// replicas have the record, by default fsynced, so a result is not lost
		// after its input offset is committed. On the one-broker dev stack that
		// majority is the only copy, and --mode=dev-container acknowledges
		// before fsync (write caching); dev/topics.sh says what production needs.
		kgo.RequiredAcks(kgo.AllISRAcks()),
		// Without a logger franz-go is silent: a SASL failure, a metadata
		// error or a produce retry would show only as a stalled lane.
		kgo.WithLogger(kgoLogger{log.With("source", "franz-go")}),
	}
	if cfg.TLS {
		opts = append(opts, kgo.DialTLS())
	}
	if cfg.SASLUser != "" {
		opts = append(opts, kgo.SASL(scram.Auth{User: cfg.SASLUser, Pass: cfg.SASLPassword}.AsSha256Mechanism()))
	}
	cl, err := kgo.NewClient(append(opts, extra...)...)
	if err != nil {
		return nil, fmt.Errorf("kafka client: %w", err)
	}
	return cl, nil
}

// kgoLogger is a kgo.Logger over slog at Warn: franz-go's info and debug
// lines (every join, every metadata refresh) would break the quiet log.
type kgoLogger struct{ log *slog.Logger }

func (kgoLogger) Level() kgo.LogLevel { return kgo.LogLevelWarn }

func (l kgoLogger) Log(level kgo.LogLevel, msg string, keyvals ...any) {
	lvl := slog.LevelWarn
	if level == kgo.LogLevelError {
		lvl = slog.LevelError
	}
	l.log.Log(context.Background(), lvl, msg, keyvals...)
}
