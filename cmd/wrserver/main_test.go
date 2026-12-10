// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package main

import (
	"bytes"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	pb "github.com/google/webrisk/internal/webrisk_proto"
)

// Provide an override hostname so that we can run the test within Docker's build step.
var (
	hostnameFlag = flag.String("hostname", "http://[::1]:8080", "Specify a hostname for testing.")
)

// isClosed checks if a channel is closed without blocking the thread.
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// closeOrTimeout waits for a channel to close for `ms` milliseconds and sends an error on timeout.
func closeOrTimeout(t *testing.T, ms int64, ch chan struct{}, txt string) {
	to := time.After(time.Duration(ms) * time.Millisecond)

	for !isClosed(ch) {
		select {
		case <-to:
			t.Errorf("Timeout Error Waiting for: %s", txt)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// closeOrTimeout2 waits for a channel to close for `ms` milliseconds and sends an error on timeout.
// This second function takes a one-way channel.
func closeOrTimeout2(t *testing.T, ms int64, ch <-chan struct{}, txt string) {
	to := time.After(time.Duration(ms) * time.Millisecond)

	for !isClosed(ch) {
		select {
		case <-to:
			t.Errorf("Timeout Error Waiting for: %s", txt)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// mockHandler is used to send a simple response and signal when started and finished.
func mockHandler(start, fin chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		close(start)
		io.WriteString(w, "Hello there.")
		close(fin)
	}
}

func TestServerShutdown(t *testing.T) {
	// Channels for our handler to use later.
	started := make(chan struct{})
	finished := make(chan struct{})

	// Set up mock handler and server.
	mux := http.NewServeMux()
	mux.HandleFunc("/", mockHandler(started, finished))

	testServer := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}

	// Start server and wait for it to be ready.
	exit, down := runServer(testServer)
	time.Sleep(1 * time.Second)

	// Open a test connection.
	_, err := http.Get(*hostnameFlag + "/")
	if err != nil {
		t.Fatalf("Error connecting to server, test cannot continue: %v", err)
	}

	// Wait for confirmation the request was received.
	closeOrTimeout(t, 1000, started, "Request Received")

	// Send a SIGTERM to the server to gracefully exit.
	exit <- syscall.SIGTERM

	// Wait for confirmation the request was finished.
	closeOrTimeout(t, 1000, finished, "Response Finished")

	// Wait for confirmation the server is down.
	closeOrTimeout2(t, 1000, down, "Server Shutting Down")

	// Make sure the server will not accept more connections.
	_, err = http.Get(*hostnameFlag + "/")
	if err == nil {
		t.Errorf("Server accepted connection when it should be shut down.")
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type repeatReader struct {
	b byte
}

func (r repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestUnmarshalValidRequests(t *testing.T) {
	const wantURI = "http://example.com/"

	protoBytes, err := proto.Marshal(&pb.SearchUrisRequest{Uri: wantURI})
	if err != nil {
		t.Fatalf("proto.Marshal failed: %v", err)
	}

	jsonBody := `{"uri":"` + wantURI + `"}`
	paddedJSON := strings.Repeat(" ", maxRequestBodySize-len(jsonBody)) + jsonBody

	tests := []struct {
		name        string
		contentType string
		body        []byte
		wantMIME    string
	}{
		{
			name:        "json",
			contentType: mimeJSON,
			body:        []byte(jsonBody),
			wantMIME:    mimeJSON,
		},
		{
			name:        "json_at_exact_limit",
			contentType: mimeJSON,
			body:        []byte(paddedJSON),
			wantMIME:    mimeJSON,
		},
		{
			name:        "protobuf",
			contentType: mimeProto,
			body:        protoBytes,
			wantMIME:    mimeProto,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, findThreatPath, bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			pbReq := new(pb.SearchUrisRequest)
			gotMIME, err := unmarshal(rec, req, pbReq)
			if err != nil {
				t.Fatalf("unmarshal failed: %v", err)
			}
			if gotMIME != tc.wantMIME {
				t.Errorf("unmarshal mime = %q, want %q", gotMIME, tc.wantMIME)
			}
			if pbReq.GetUri() != wantURI {
				t.Errorf("unmarshal uri = %q, want %q", pbReq.GetUri(), wantURI)
			}
		})
	}
}

func TestUnmarshalOversizedBody(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        func() io.Reader
	}{
		{
			name:        "json_one_byte_over_limit",
			contentType: mimeJSON,
			body: func() io.Reader {
				return io.LimitReader(repeatReader{b: ' '}, maxRequestBodySize+1)
			},
		},
		{
			name:        "json_streaming_large",
			contentType: mimeJSON,
			body: func() io.Reader {
				return io.MultiReader(
					strings.NewReader(`{"uri":"`),
					repeatReader{b: 'a'},
				)
			},
		},
		{
			name:        "protobuf_one_byte_over_limit",
			contentType: mimeProto,
			body: func() io.Reader {
				return io.LimitReader(repeatReader{b: 0}, maxRequestBodySize+1)
			},
		},
		{
			name:        "protobuf_streaming_large",
			contentType: mimeProto,
			body: func() io.Reader {
				return repeatReader{b: 0}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &countingReader{r: tc.body()}
			req := httptest.NewRequest(http.MethodPost, findThreatPath, cr)
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			pbReq := new(pb.SearchUrisRequest)
			_, err := unmarshal(rec, req, pbReq)
			if err == nil {
				t.Fatalf("unmarshal succeeded for oversized body, want error")
			}
			if !strings.Contains(err.Error(), "request body too large") {
				t.Errorf("unmarshal error = %q, want substring %q", err.Error(), "request body too large")
			}
			if cr.n > maxRequestBodySize+1 {
				t.Errorf("read %d bytes from body, want at most %d", cr.n, maxRequestBodySize+1)
			}
		})
	}
}

func TestServeLookupsOversizedBody(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		bodyByte    byte
	}{
		{
			name:        "json",
			contentType: mimeJSON,
			bodyByte:    ' ',
		},
		{
			name:        "protobuf",
			contentType: mimeProto,
			bodyByte:    0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &countingReader{r: repeatReader{b: tc.bodyByte}}
			req := httptest.NewRequest(http.MethodPost, findThreatPath, cr)
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()

			serveLookups(rec, req, nil)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status code = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if !strings.Contains(rec.Body.String(), "request body too large") {
				t.Errorf("response body = %q, want substring %q", rec.Body.String(), "request body too large")
			}
			if cr.n > maxRequestBodySize+1 {
				t.Errorf("read %d bytes from body, want at most %d", cr.n, maxRequestBodySize+1)
			}
		})
	}
}

func TestServeLookupsClosesConnectionOnOversizedBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveLookups(w, r, nil)
	}))
	defer ts.Close()

	// Verify that oversized requests over a real HTTP connection close cleanly.
	body := bytes.Repeat([]byte{0}, maxRequestBodySize+1)
	resp, err := ts.Client().Post(ts.URL+findThreatPath, mimeProto, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response body failed: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status code = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
	if !strings.Contains(string(respBody), "request body too large") {
		t.Errorf("response body = %q, want substring %q", string(respBody), "request body too large")
	}
	if !resp.Close {
		t.Errorf("resp.Close = false, want true (Connection: close from MaxBytesReader)")
	}
}
