//go:build !nomodel && ((linux && (amd64 || arm64)) || darwin)

package model

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"

	ort "github.com/shota3506/onnxruntime-purego/onnxruntime"
)

const supported = true

var errUnsupported error

// ortAPIVersion is the C API the binding speaks. Every ONNX Runtime from 1.23
// on provides it.
const ortAPIVersion = 23

// onnxSession is an ONNX Runtime inference session.
type onnxSession struct {
	runtime *ort.Runtime
	env     *ort.Env
	session *ort.Session
}

// newSession loads the ONNX Runtime library and an encoder.
func newSession(library string, encoder []byte) (session, error) {
	rt, err := ort.NewRuntime(library, ortAPIVersion)
	if err != nil {
		return nil, fmt.Errorf("ONNX Runtime: %w", err)
	}
	s := &onnxSession{runtime: rt}
	if s.env, err = rt.NewEnv("portcullis", ort.LoggingLevelError); err != nil {
		s.close()
		return nil, fmt.Errorf("ONNX Runtime: %w", err)
	}
	// One thread per inference: concurrency comes from the callers, so the
	// number of cores the model can take is theirs to decide, and no pool of
	// spinning threads competes with request handling.
	s.session, err = rt.NewSessionFromReader(s.env, bytes.NewReader(encoder), &ort.SessionOptions{IntraOpNumThreads: 1})
	if err != nil {
		s.close()
		return nil, fmt.Errorf("ONNX Runtime: %w", err)
	}
	return s, nil
}

// run implements session.
func (s *onnxSession) run(ids, mask []int64) (float32, error) {
	// The tensors point into these slices rather than copying them.
	defer runtime.KeepAlive(ids)
	defer runtime.KeepAlive(mask)

	shape := []int64{1, int64(len(ids))}
	idTensor, err := ort.NewTensorValue(s.runtime, ids, shape)
	if err != nil {
		return 0, err
	}
	defer idTensor.Close()
	maskTensor, err := ort.NewTensorValue(s.runtime, mask, shape)
	if err != nil {
		return 0, err
	}
	defer maskTensor.Close()

	out, err := s.session.Run(context.Background(),
		map[string]*ort.Value{"input_ids": idTensor, "attention_mask": maskTensor},
		ort.WithOutputNames("base_logit"))
	if err != nil {
		return 0, err
	}
	logit := out["base_logit"]
	defer logit.Close()
	values, _, err := ort.GetTensorData[float32](logit)
	if err != nil {
		return 0, err
	}
	if len(values) != 1 {
		return 0, errors.New("the model returned an unexpected number of scores")
	}
	return values[0], nil
}

// close implements session.
func (s *onnxSession) close() {
	if s.session != nil {
		s.session.Close()
	}
	if s.env != nil {
		s.env.Close()
	}
	_ = s.runtime.Close()
}
