// Lag: how many records of a topic the consumer group has not committed, read from the broker.
// It needs no fetch by the consumer, so a consumer that is wedged before fetching still shows its backlog.

package kafka

import (
	"context"
	"errors"
	"fmt"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// requester is the part of *kgo.Client Lag uses; kgo routes each request to
// the partition leaders or the group coordinator.
type requester interface {
	Request(ctx context.Context, req kmsg.Request) (kmsg.Response, error)
}

// Lag returns the records of topic past group's committed offset, summed
// over partitions: high watermark minus committed offset. A partition with
// no commit counts from its log start, where the group begins
// (ConsumeResetOffset in NewClient).
func Lag(ctx context.Context, cl requester, group, topic string) (int64, error) {
	meta := kmsg.NewPtrMetadataRequest()
	meta.Topics = []kmsg.MetadataRequestTopic{{Topic: &topic}}
	mr, err := cl.Request(ctx, meta)
	if err != nil {
		return 0, fmt.Errorf("lag: metadata: %w", err)
	}
	mt := mr.(*kmsg.MetadataResponse).Topics
	if len(mt) != 1 {
		return 0, fmt.Errorf("lag: metadata for %s has %d topics", topic, len(mt))
	}
	if err := kerr.ErrorForCode(mt[0].ErrorCode); err != nil {
		return 0, fmt.Errorf("lag: metadata for %s: %w", topic, err)
	}
	var parts []int32
	for _, p := range mt[0].Partitions {
		parts = append(parts, p.Partition)
	}

	// Timestamp -1 asks for the high watermark, -2 for the log start.
	offsets := func(ts int64) (map[int32]int64, error) {
		req := kmsg.NewPtrListOffsetsRequest()
		t := kmsg.ListOffsetsRequestTopic{Topic: topic}
		for _, p := range parts {
			rp := kmsg.NewListOffsetsRequestTopicPartition()
			rp.Partition, rp.Timestamp = p, ts
			t.Partitions = append(t.Partitions, rp)
		}
		req.Topics = []kmsg.ListOffsetsRequestTopic{t}
		resp, err := cl.Request(ctx, req)
		if err != nil {
			return nil, err
		}
		out := map[int32]int64{}
		for _, rt := range resp.(*kmsg.ListOffsetsResponse).Topics {
			for _, p := range rt.Partitions {
				if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
					return nil, fmt.Errorf("partition %d: %w", p.Partition, err)
				}
				out[p.Partition] = p.Offset
			}
		}
		return out, nil
	}
	end, err := offsets(-1)
	if err != nil {
		return 0, fmt.Errorf("lag: high watermarks: %w", err)
	}
	start, err := offsets(-2)
	if err != nil {
		return 0, fmt.Errorf("lag: log starts: %w", err)
	}

	of := kmsg.NewPtrOffsetFetchRequest()
	of.Groups = []kmsg.OffsetFetchRequestGroup{{Group: group, Topics: []kmsg.OffsetFetchRequestGroupTopic{{Topic: topic, Partitions: parts}}}}
	fr, err := cl.Request(ctx, of)
	if err != nil {
		return 0, fmt.Errorf("lag: committed offsets: %w", err)
	}
	committed := map[int32]int64{}
	for _, g := range fr.(*kmsg.OffsetFetchResponse).Groups {
		if err := kerr.ErrorForCode(g.ErrorCode); err != nil {
			return 0, fmt.Errorf("lag: committed offsets of %s: %w", group, err)
		}
		for _, t := range g.Topics {
			for _, p := range t.Partitions {
				if err := kerr.ErrorForCode(p.ErrorCode); err != nil {
					return 0, fmt.Errorf("lag: committed offset of partition %d: %w", p.Partition, err)
				}
				committed[p.Partition] = p.Offset
			}
		}
	}

	var lag int64
	for _, p := range parts {
		hw, ok := end[p]
		if !ok {
			return 0, errors.New("lag: no high watermark for a partition")
		}
		// -1 (or no entry): nothing committed on this partition yet.
		at, ok := committed[p]
		if !ok || at < start[p] {
			at = start[p]
		}
		if hw > at {
			lag += hw - at
		}
	}
	return lag, nil
}
