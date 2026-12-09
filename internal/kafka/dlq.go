// dlqRecord: wraps the original record for the dead-letter topic.
// Headers carry the error, attempt count, and original topic, partition and offset.
// Key and value are unchanged so replay is a plain re-produce.

package kafka

import (
	"strconv"

	"github.com/twmb/franz-go/pkg/kgo"
)

// dlqRecord copies src to the dead-letter topic with enough context to
// diagnose the failure and replay the record later.
func dlqRecord(topic string, src *kgo.Record, cause error, attempts int) *kgo.Record {
	return &kgo.Record{
		Topic: topic,
		Key:   src.Key,
		Value: src.Value,
		Headers: append(append([]kgo.RecordHeader(nil), src.Headers...),
			kgo.RecordHeader{Key: "dlq-error", Value: []byte(cause.Error())},
			kgo.RecordHeader{Key: "dlq-attempts", Value: []byte(strconv.Itoa(attempts))},
			kgo.RecordHeader{Key: "dlq-topic", Value: []byte(src.Topic)},
			kgo.RecordHeader{Key: "dlq-partition", Value: []byte(strconv.FormatInt(int64(src.Partition), 10))},
			kgo.RecordHeader{Key: "dlq-offset", Value: []byte(strconv.FormatInt(src.Offset, 10))},
		),
	}
}
