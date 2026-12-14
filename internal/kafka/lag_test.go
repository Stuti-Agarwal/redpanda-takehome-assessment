// Tests for Lag against canned broker answers.

package kafka

import (
	"context"
	"errors"
	"testing"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// broker answers Lag's three requests: partitions 0-2, high watermarks,
// log starts and committed offsets per partition (-1: none).
type broker struct {
	hw, start, committed []int64
	groupErr             int16
}

func (b broker) Request(_ context.Context, req kmsg.Request) (kmsg.Response, error) {
	switch r := req.(type) {
	case *kmsg.MetadataRequest:
		t := kmsg.MetadataResponseTopic{Topic: r.Topics[0].Topic}
		for i := range b.hw {
			t.Partitions = append(t.Partitions, kmsg.MetadataResponseTopicPartition{Partition: int32(i)})
		}
		return &kmsg.MetadataResponse{Topics: []kmsg.MetadataResponseTopic{t}}, nil
	case *kmsg.ListOffsetsRequest:
		at := b.hw
		if r.Topics[0].Partitions[0].Timestamp == -2 {
			at = b.start
		}
		t := kmsg.ListOffsetsResponseTopic{Topic: r.Topics[0].Topic}
		for _, p := range r.Topics[0].Partitions {
			t.Partitions = append(t.Partitions, kmsg.ListOffsetsResponseTopicPartition{Partition: p.Partition, Offset: at[p.Partition]})
		}
		return &kmsg.ListOffsetsResponse{Topics: []kmsg.ListOffsetsResponseTopic{t}}, nil
	case *kmsg.OffsetFetchRequest:
		g := kmsg.OffsetFetchResponseGroup{Group: r.Groups[0].Group, ErrorCode: b.groupErr}
		t := kmsg.OffsetFetchResponseGroupTopic{Topic: r.Groups[0].Topics[0].Topic}
		for i, c := range b.committed {
			t.Partitions = append(t.Partitions, kmsg.OffsetFetchResponseGroupTopicPartition{Partition: int32(i), Offset: c})
		}
		g.Topics = []kmsg.OffsetFetchResponseGroupTopic{t}
		return &kmsg.OffsetFetchResponse{Groups: []kmsg.OffsetFetchResponseGroup{g}}, nil
	}
	return nil, errors.New("unexpected request")
}

func TestLagIsHighWatermarkMinusCommitted(t *testing.T) {
	// 0: 3 waiting; 1: caught up; 2: nothing committed, so from log start (10);
	// a commit behind the log start (retention deleted it) also counts from there.
	b := broker{hw: []int64{10, 7, 15}, start: []int64{0, 0, 10}, committed: []int64{7, 7, -1}}
	if got, err := Lag(context.Background(), b, "g", "cve.priority"); err != nil || got != 3+0+5 {
		t.Errorf("Lag = %d, %v; want 8", got, err)
	}
	b.committed = []int64{7, 7, 4}
	if got, _ := Lag(context.Background(), b, "g", "cve.priority"); got != 8 {
		t.Errorf("commit behind log start: Lag = %d, want 8", got)
	}
	b.groupErr = kerr.GroupAuthorizationFailed.Code
	if _, err := Lag(context.Background(), b, "g", "cve.priority"); !errors.Is(err, kerr.GroupAuthorizationFailed) {
		t.Errorf("group error: %v", err)
	}
}
