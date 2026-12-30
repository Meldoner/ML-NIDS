// Command interop verifies Python's request and returns the shared response in protobuf.
package main

import (
	"io"
	"log"
	"os"

	nids "github.com/Meldoner/ML-NIDS/build/go/nids/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func readExample(name string, msg proto.Message) {
	data, err := os.ReadFile("contracts/examples/" + name + ".json")
	if err != nil {
		log.Fatal(err)
	}
	if err := protojson.Unmarshal(data, msg); err != nil {
		log.Fatal(err)
	}
}

func main() {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		log.Fatal(err)
	}
	var expected, received nids.PredictBatchRequest
	readExample("predict", &expected)
	if err := proto.Unmarshal(data, &received); err != nil {
		log.Fatal(err)
	}
	if !proto.Equal(&expected, &received) {
		log.Fatal("Python request differs from the Go fixture")
	}
	var response nids.PredictBatchResponse
	readExample("result", &response)
	wire, err := proto.Marshal(&response)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stdout.Write(wire); err != nil {
		log.Fatal(err)
	}
}
