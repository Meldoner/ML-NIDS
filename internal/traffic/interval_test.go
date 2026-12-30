package traffic

import (
	"encoding/json"
	"os"
	"testing"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestModelInput(t *testing.T) {
	data, err := os.ReadFile("../../contracts/examples/traffic-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var batch Batch
	if err := json.Unmarshal(data, &batch); err != nil {
		t.Fatal(err)
	}
	i := batch.Intervals[0]
	got, err := i.ModelInput(batch.Version)
	if err != nil {
		t.Fatal(err)
	}
	var want nids.PredictBatchRequest
	fixture, err := os.ReadFile("../../contracts/examples/predict.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := protojson.Unmarshal(fixture, &want); err != nil {
		t.Fatal(err)
	}
	request := &nids.PredictBatchRequest{
		SensorId: batch.SensorID, RunId: batch.RunID, BatchId: batch.BatchID,
		FeatureVersion: batch.Version, Intervals: []*nids.IntervalInput{got},
	}
	if !proto.Equal(request, &want) {
		t.Fatalf("unexpected request %v", request)
	}
	if _, err := i.ModelInput(2); err == nil {
		t.Fatal("accepted unknown feature version")
	}
	i.Partial = true
	if input, err := i.ModelInput(1); err != nil || input != nil {
		t.Fatal("partial window must skip inference")
	}
	i.Partial = false
	i.Stats.SynCount = nil
	if _, err := i.ModelInput(1); err == nil {
		t.Fatal("missing SYN counter was treated as zero")
	}
	i.Stats.SynCount = proto.Uint32(0)
	i.LastSeen = i.End
	if _, err := i.ModelInput(1); err == nil {
		t.Fatal("accepted a packet on the excluded boundary")
	}
	i.LastSeen = i.FirstSeen
	i.Stats.PacketCount = proto.Uint32(1)
	i.Stats.PayloadBytes = proto.Uint32(100)
	i.Stats.AckCount = proto.Uint32(1)
	i.Stats.IatMinMs, i.Stats.IatMaxMs = proto.Float64(0), proto.Float64(0)
	i.Stats.IatMeanMs, i.Stats.IatStdMs = proto.Float64(0), proto.Float64(0)
	single, err := i.ModelInput(1)
	if err != nil {
		t.Fatal(err)
	}
	if single.Features.GetFlowDurationMs() != 0 || single.Features.GetPacketsPerSec() != 10 || single.Features.GetBytesPerSec() != 1000 {
		t.Fatalf("rates must use the observation window: %v", single)
	}
	i.Stats.BytesPerSec = proto.Float64(1000)
	if _, err := i.ModelInput(1); err == nil {
		t.Fatal("accepted a derived field from HTTP")
	}
}
