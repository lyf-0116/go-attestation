// Copyright 2019 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

package attest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
)

// Dump describes the layout of serialized information from the dump command.
type Dump struct {
	Static struct {
		EKPem []byte
	}

	AK AttestationParameters

	Quote struct {
		Nonce     []byte
		Alg       HashAlg
		Quote     []byte
		Signature []byte
	}

	Log struct {
		PCRs   []PCR
		PCRAlg tpm2.Algorithm
		Raw    []byte // The measured boot log in binary form.
	}
}

func TestParseEventLogWindows(t *testing.T) {
	testParseEventLog(t, "testdata/windows_gcp_shielded_vm.json")
}

func testParseEventLog(t *testing.T, testdata string) {
	data, err := os.ReadFile(testdata)
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	var dump Dump
	if err := json.Unmarshal(data, &dump); err != nil {
		t.Fatalf("parsing test data: %v", err)
	}
	if _, err := ParseEventLog(dump.Log.Raw); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseCryptoAgileEventLog(t *testing.T) {
	data, err := os.ReadFile("testdata/crypto_agile_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	if _, err := ParseEventLog(data); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestEventLog(t *testing.T) {
	testEventLog(t, "testdata/windows_gcp_shielded_vm.json")
}

func testEventLog(t *testing.T, testdata string) {
	data, err := os.ReadFile(testdata)
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	var dump Dump
	if err := json.Unmarshal(data, &dump); err != nil {
		t.Fatalf("parsing test data: %v", err)
	}

	ak, err := ParseAKPublic(dump.AK.Public)
	if err != nil {
		t.Fatalf("parsing AK: %v", err)
	}
	if err := ak.Verify(Quote{
		Quote:     dump.Quote.Quote,
		Signature: dump.Quote.Signature,
	}, dump.Log.PCRs, dump.Quote.Nonce); err != nil {
		t.Fatalf("verifying quote: %v", err)
	}

	el, err := ParseEventLog(dump.Log.Raw)
	if err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
	events, err := el.VerifyAll(dump.Log.PCRs)
	if err != nil {
		t.Fatalf("validating event log: %v", err)
	}

	for i, e := range events {
		if e.sequence != i {
			t.Errorf("event out of order: events[%d].sequence = %d, want %d", i, e.sequence, i)
		}
	}
}

func TestParseEventLogEventSizeTooLarge(t *testing.T) {
	data := []byte{
		// PCR index
		0x30, 0x34, 0x39, 0x33,
		// type
		0x36, 0x30, 0x30, 0x32,

		// Digest
		0x31, 0x39, 0x36, 0x33, 0x39, 0x34, 0x34, 0x37, 0x39, 0x32,
		0x31, 0x32, 0x32, 0x37, 0x39, 0x30, 0x34, 0x30, 0x31, 0x6d,

		// Event size (3.183 GB)
		0xbd, 0xbf, 0xef, 0x47,

		// "event data"
		0x00, 0x00, 0x00, 0x00,
	}

	// If this doesn't panic, the test passed
	// TODO(ericchiang): use errors.As once go-attestation switches to Go 1.13.
	_, err := ParseEventLog(data)
	if err == nil {
		t.Fatalf("expected parsing invalid event log to fail")
	}
}

func TestParseEventLogEventSizeZero(t *testing.T) {
	data := []byte{
		// PCR index
		0x4, 0x0, 0x0, 0x0,

		// type
		0xd, 0x0, 0x0, 0x0,

		// Digest
		0x94, 0x2d, 0xb7, 0x4a, 0xa7, 0x37, 0x5b, 0x23, 0xea, 0x23,
		0x58, 0xeb, 0x3b, 0x31, 0x59, 0x88, 0x60, 0xf6, 0x90, 0x59,

		// Event size (0 B)
		0x0, 0x0, 0x0, 0x0,

		// no "event data"
	}

	if _, err := parseRawEvent(bytes.NewBuffer(data), nil); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseEventLog2EventSizeZero(t *testing.T) {
	data := []byte{
		// PCR index
		0x0, 0x0, 0x0, 0x0,

		// type
		0x7, 0x0, 0x0, 0x0,

		// number of digests
		0x1, 0x0, 0x0, 0x0,

		// algorithm
		0xb, 0x0,

		// Digest
		0xc8, 0xe3, 0x88, 0xb4, 0x79, 0x12, 0x86, 0x0c,
		0x66, 0xa1, 0x5d, 0xad, 0xc4, 0x34, 0xf5, 0xdf,
		0x73, 0x6c, 0x3a, 0xb4, 0xbe, 0x52, 0x07, 0x08,
		0xdf, 0xac, 0x48, 0x2d, 0x71, 0xce, 0xa0, 0x73,

		// Event size (0 B)
		0x0, 0x0, 0x0, 0x0,

		// no "event data"
	}

	specID := &specIDEvent{
		algs: []specAlgSize{
			{ID: uint16(tpm2.AlgSHA256), Size: 32},
		},
	}

	if _, err := parseRawEvent2(bytes.NewBuffer(data), specID); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseShortNoAction(t *testing.T) {
	// https://trustedcomputinggroup.org/wp-content/uploads/TCG_PCClientSpecPlat_TPM_2p0_1p04_pub.pdf#page=110
	// says: "For EV_NO_ACTION events other than the EFI Specification ID event
	// (Section 9.4.5.1) the log will ...". Thus it is concluded other
	// than "EFI Specification ID" events are also valid as NO_ACTION events.
	//
	// Currently we just assume that such events will have Data shorter than
	// "EFI Specification ID" field.

	data, err := os.ReadFile("testdata/short_no_action_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}
	if _, err := ParseEventLog(data); err != nil {
		t.Fatalf("parsing event log: %v", err)
	}
}

func TestParseSpecIDEvent(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    []uint16
		wantErr bool
	}{
		{
			name: "sha1",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x1, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []uint16{0x0004},
		},
		{
			name: "sha1_and_sha256",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			want: []uint16{0x0004, 0x000B},
		},
		{
			name: "invalid_version",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x2,                // version minor
				0x1,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x0, // SHA256
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "malicious_number_of_algs",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                    // version minor
				0x2,                    // version major
				0x0,                    // errata
				0x8,                    // uintn size
				0xff, 0xff, 0xff, 0xff, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "duplicate_algs",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "unknown_alg",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x01, // not a hash algorithm
				0x20, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
		{
			name: "wrong_digest_size",
			data: append(
				[]byte("Spec ID Event03"), 0x0,
				0x0, 0x0, 0x0, 0x0, // platform class
				0x0,                // version minor
				0x2,                // version major
				0x0,                // errata
				0x8,                // uintn size
				0x2, 0x0, 0x0, 0x0, // num algs
				0x04, 0x0, // SHA1
				0x14, 0x0, // size
				0x0B, 0x0, // SHA256
				0x01, 0x0, // size
				0x2, // vendor info size
				0x0, 0x0,
			),
			wantErr: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			spec, err := parseSpecIDEvent(test.data)
			var algs []uint16
			if (err != nil) != test.wantErr {
				t.Fatalf("parsing spec, wantErr=%t, got=%v", test.wantErr, err)
			}
			if err != nil {
				return
			}
			algsEq := func(want, got []uint16) bool {
				if len(got) != len(want) {
					return false
				}
				for i, alg := range got {
					if want[i] != alg {
						return false
					}
				}
				return true
			}

			for _, alg := range spec.algs {
				algs = append(algs, alg.ID)
			}

			if !algsEq(test.want, algs) {
				t.Errorf("algorithms, got=%x, want=%x", spec.algs, test.want)
			}
		})
	}
}

// ebsTestLog builds a TPM 2.0 (crypto agile) event log whose PCR 5 holds a
// single measured event, optionally tagged with the vendor info a firmware
// places in its Spec ID event. It returns the log, the PCR 5 digest produced by
// the measured events alone, and the digest each documented Exit Boot Services
// workaround produces once its synthetic events are replayed.
func ebsTestLog(t *testing.T, vendorInfo string) (el *EventLog, measuredOnly PCR, rescued []PCR) {
	t.Helper()
	alg := crypto.SHA256
	realDigest := sha256.Sum256([]byte("measured boot event"))

	extend := func(prev, d []byte) []byte {
		h := alg.New()
		h.Write(prev)
		h.Write(d)
		return h.Sum(nil)
	}
	zero := make([]byte, alg.Size())

	el = &EventLog{
		Algs: []HashAlg{HashSHA256},
		rawEvents: []rawEvent{
			{
				sequence: 0,
				index:    5,
				typ:      EventType(1),
				data:     []byte("measured boot event"),
				digests:  []digest{{hash: alg, data: realDigest[:]}},
			},
		},
		specIDEvent: &specIDEvent{
			algs:       []specAlgSize{{ID: uint16(tpm2.AlgSHA256), Size: uint16(alg.Size())}},
			vendorInfo: vendorInfo,
		},
	}

	measured := extend(zero, realDigest[:])
	measuredOnly = PCR{Index: 5, Digest: measured, DigestAlg: alg}
	for _, wkrd := range eventlogWorkarounds {
		candidate := el.clone()
		if err := wkrd.apply(candidate); err != nil {
			t.Fatalf("applying workaround %q: %v", wkrd.id, err)
		}
		replay := measured
		for _, re := range candidate.rawEvents {
			if re.index != 5 || !re.synthetic {
				continue
			}
			for _, d := range re.digests {
				if d.hash == alg {
					replay = extend(replay, d.data)
				}
			}
		}
		rescued = append(rescued, PCR{Index: 5, Digest: replay, DigestAlg: alg})
	}
	return el, measuredOnly, rescued
}

func TestEBSVerifyWorkaround(t *testing.T) {
	const knownVendor = "go-attestation-test-ebs"

	t.Run("known vendor rescued by Verify", func(t *testing.T) {
		el, _, rescued := ebsTestLog(t, knownVendor)

		var events []Event
		var matched bool
		for _, pcr := range rescued {
			got, err := el.Verify([]PCR{pcr})
			if err == nil {
				events, matched = got, true
				break
			}
		}
		if !matched {
			t.Fatalf("Verify() did not rescue the known-affected vendor for any workaround")
		}

		// The rescue must append an explicitly typed, flagged EFI action event.
		var synthetic []Event
		for _, ev := range events {
			if ev.Synthetic {
				synthetic = append(synthetic, ev)
			}
		}
		if len(synthetic) == 0 {
			t.Fatalf("Verify() returned no synthetic workaround events")
		}
		for _, ev := range synthetic {
			if ev.Type != eventTypeEFIAction {
				t.Errorf("synthetic event type = %v, want %v", ev.Type, eventTypeEFIAction)
			}
			if ev.Index != 5 {
				t.Errorf("synthetic event index = %d, want 5", ev.Index)
			}
		}

		// PCR 5 also carries a real measured event, so VerifyAll still explains
		// it; the synthetic events must merely be surfaced as such, never
		// mistaken for genuine measurements. A PCR explained only by synthetic
		// events is rejected in TestVerifyAllIgnoresSyntheticEvents.
		for _, pcr := range rescued {
			got, err := el.VerifyAll([]PCR{pcr})
			if err != nil {
				t.Fatalf("VerifyAll() failed for a PCR with a real measured event: %v", err)
			}
			var hasReal, hasSynthetic bool
			for _, ev := range got {
				hasReal = hasReal || !ev.Synthetic
				hasSynthetic = hasSynthetic || ev.Synthetic
			}
			if !hasReal || !hasSynthetic {
				t.Fatalf("VerifyAll() events real=%v synthetic=%v, want both present", hasReal, hasSynthetic)
			}
		}

		// Without the missing EBS event the measured log still replays cleanly.
		el2, measuredOnly, _ := ebsTestLog(t, knownVendor)
		if _, err := el2.VerifyAll([]PCR{measuredOnly}); err != nil {
			t.Fatalf("VerifyAll() on the unmodified log failed: %v", err)
		}
	})

	t.Run("unknown vendor not rescued", func(t *testing.T) {
		el, _, rescued := ebsTestLog(t, "some-other-vendor")
		for _, pcr := range rescued {
			if _, err := el.Verify([]PCR{pcr}); err == nil {
				t.Fatalf("Verify() applied the workaround for an unknown vendor")
			}
			if _, err := el.VerifyAll([]PCR{pcr}); err == nil {
				t.Fatalf("VerifyAll() applied the workaround for an unknown vendor")
			}
		}
	})

	t.Run("failure on another PCR not rescued", func(t *testing.T) {
		// A known-affected vendor, but the replay failure is on PCR 7 rather
		// than the PCR the EBS bug touches (PCR 5). The workaround must stay
		// inert even though the vendor matches.
		alg := crypto.SHA256
		pcr5Digest := sha256.Sum256([]byte("pcr 5 event"))
		pcr7Digest := sha256.Sum256([]byte("pcr 7 event"))
		el := &EventLog{
			Algs: []HashAlg{HashSHA256},
			rawEvents: []rawEvent{
				{sequence: 0, index: 5, typ: EventType(1), digests: []digest{{hash: alg, data: pcr5Digest[:]}}},
				{sequence: 1, index: 7, typ: EventType(1), digests: []digest{{hash: alg, data: pcr7Digest[:]}}},
			},
			specIDEvent: &specIDEvent{
				algs:       []specAlgSize{{ID: uint16(tpm2.AlgSHA256), Size: uint16(alg.Size())}},
				vendorInfo: knownVendor,
			},
		}
		zero := make([]byte, alg.Size())
		extend := func(prev, d []byte) []byte {
			h := alg.New()
			h.Write(prev)
			h.Write(d)
			return h.Sum(nil)
		}
		measuredOnly := PCR{Index: 5, Digest: extend(zero, pcr5Digest[:]), DigestAlg: alg}
		bogus := bytes.Repeat([]byte{0xab}, alg.Size())
		pcrs := []PCR{
			measuredOnly,
			{Index: 7, Digest: bogus, DigestAlg: crypto.SHA256},
		}
		events, err := el.Verify(pcrs)
		if err == nil {
			t.Fatalf("Verify() unexpectedly succeeded with a failing PCR 7")
		}
		for _, ev := range events {
			if ev.Synthetic {
				t.Fatalf("Verify() injected a synthetic event for a failure outside PCR 5")
			}
		}
	})

	t.Run("log without spec ID event not rescued", func(t *testing.T) {
		// The original TPM 1.2 SHA1 fixture has no Spec ID event, so it cannot
		// identify a known-affected vendor and the workaround must not fire.
		elr, err := os.ReadFile("testdata/ebs_event_missing_eventlog")
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := ParseEventLog(elr)
		if err != nil {
			t.Fatalf("ParseEventLog() failed: %v", err)
		}
		if legacy.specIDEvent != nil {
			t.Fatalf("legacy fixture unexpectedly carries a Spec ID event")
		}
		pcr5 := []PCR{
			{
				Index: 5,
				Digest: []byte{
					0x31, 0x24, 0x58, 0x08, 0xd6, 0xd3, 0x58, 0x49, 0xbc, 0x39,
					0x4f, 0x63, 0x43, 0xf2, 0xb3, 0xff, 0x90, 0x8e, 0xd5, 0xe3,
				},
				DigestAlg: crypto.SHA1,
			},
			{
				Index: 5,
				Digest: []byte{
					0x6c, 0xae, 0xa1, 0x23, 0xfa, 0x61, 0x11, 0x30, 0x5e, 0xe6, 0x24,
					0xe4, 0x52, 0xe2, 0x69, 0xad, 0x14, 0xac, 0x52, 0x2a, 0xb8, 0xbf,
					0x0c, 0x88, 0xe1, 0x16, 0x16, 0xde, 0x4c, 0x22, 0x2f, 0x7d,
				},
				DigestAlg: crypto.SHA256,
			},
		}
		if _, err := legacy.Verify(pcr5); err == nil {
			t.Fatalf("Verify() applied the workaround to a log without a Spec ID event")
		}
		if _, err := legacy.VerifyAll(pcr5); err == nil {
			t.Fatalf("VerifyAll() applied the workaround to a log without a Spec ID event")
		}
	})
}

func TestAppendEvents(t *testing.T) {
	base, err := os.ReadFile("testdata/ubuntu_2104_shielded_vm_no_secure_boot_eventlog")
	if err != nil {
		t.Fatalf("reading test data: %v", err)
	}

	extraLog, err := base64.StdEncoding.DecodeString(`AAAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACUAAABTcGVjIElEIEV2ZW50MDMAAAAAAAACAAEC
AAAABAAUAAsAIAAACAAAAAYAAAACAAAABACX3UqVWDMNeg2Hkxyy6Q35wO4yBwsAVXbW4fKD8+xm
Kv75L4ecBpvSR4d6bz+A7z1prUcKPuMrAQAACAISpgJpbWFfaGFzaD1zaGEyNTYgYXBwYXJtb3I9
MSBwY2k9bm9hZXIsbm9hdHMgcHJpbnRrLmRldmttc2c9b24gc2xhYl9ub21lcmdlIGNvbnNvbGU9
dHR5UzAsMTE1MjAwbjggY29uc29sZT10dHkwIGdsaW51eC1ib290LWltYWdlPTIwMjExMDI3LjAy
LjAzIHF1aWV0IHNwbGFzaCBwbHltb3V0aC5pZ25vcmUtc2VyaWFsLWNvbnNvbGVzIGxzbT1sb2Nr
ZG93bix5YW1hLGxvYWRwaW4sc2FmZXNldGlkLGludGVncml0eSxhcHBhcm1vcixzZWxpbnV4LHNt
YWNrLHRvbW95byxicGYgcGFuaWM9MzAgaTkxNS5lbmFibGVfcHNyPTA=`)
	if err != nil {
		t.Fatal(err)
	}

	combined, err := AppendEvents(base, extraLog)
	if err != nil {
		t.Fatalf("CombineEventLogs() failed: %v", err)
	}

	// Make sure the combined log parses successfully and has one more
	// event than the base log.
	parsedBase, err := ParseEventLog(base)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEventLog(combined)
	if err != nil {
		t.Fatalf("ParseEventLog(combined_log) failed: %v", err)
	}

	if got, want := len(parsed.rawEvents), len(parsedBase.rawEvents)+1; got != want {
		t.Errorf("unexpected number of events in combined log: got %d, want %d", got, want)
		for i, e := range parsed.rawEvents {
			t.Logf("logs[%d] = %+v", i, e)
		}
	}
}

func TestVerifyAll(t *testing.T) {
	// A SHA256 log with a StartupLocality event on PCR 0 and one event on PCR 7.
	pcr7 := sha256.Sum256([]byte("event"))
	pcr7Replay := sha256.Sum256(append(make([]byte, 32), pcr7[:]...))
	el := &EventLog{rawEvents: []rawEvent{
		{index: 0, typ: eventTypeNoAction, data: []byte("StartupLocality\x00\x03")},
		{index: 7, typ: 1, sequence: 1, digests: []digest{{hash: crypto.SHA256, data: pcr7[:]}}},
	}}

	zeros := make([]byte, 32)
	ones := bytes.Repeat([]byte{0xff}, 32)
	locality3 := append(make([]byte, 31), 3)
	bogus := bytes.Repeat([]byte{0xab}, 32)
	replayed := PCR{Index: 7, Digest: pcr7Replay[:], DigestAlg: crypto.SHA256}
	// The log has no SHA1 digests, so this entry can only pass on the back
	// of the SHA256 entry for the same index.
	sha1Bank := PCR{Index: 7, Digest: make([]byte, 20), DigestAlg: crypto.SHA1}

	for _, tc := range []struct {
		name    string
		pcrs    []PCR
		wantErr bool
	}{
		{"replayed", []PCR{replayed}, false},
		{"replay mismatch", []PCR{{Index: 7, Digest: bogus, DigestAlg: crypto.SHA256}}, true},
		{"no events zero", []PCR{{Index: 10, Digest: zeros, DigestAlg: crypto.SHA256}}, false},
		{"no events non-initial", []PCR{{Index: 10, Digest: bogus, DigestAlg: crypto.SHA256}}, true},
		{"no events pcr0 locality", []PCR{{Index: 0, Digest: locality3, DigestAlg: crypto.SHA256}}, false},
		{"no events pcr0 zero", []PCR{{Index: 0, Digest: zeros, DigestAlg: crypto.SHA256}}, true},
		{"no events drtm ones", []PCR{{Index: 17, Digest: ones, DigestAlg: crypto.SHA256}}, false},
		{"no events drtm zero", []PCR{{Index: 17, Digest: zeros, DigestAlg: crypto.SHA256}}, true},
		{"no events sha384 zero", []PCR{{Index: 10, Digest: make([]byte, 48), DigestAlg: crypto.SHA384}}, false},
		{"no events sha384 short", []PCR{{Index: 10, Digest: zeros, DigestAlg: crypto.SHA384}}, true},
		{"no events unknown alg", []PCR{{Index: 10, Digest: zeros, DigestAlg: crypto.Hash(0)}}, true},
		{"second bank unexplained", []PCR{replayed, sha1Bank}, false},
		{"second bank alone", []PCR{sha1Bank}, true},
		{"no events one bank bogus", []PCR{{Index: 16, Digest: make([]byte, 20), DigestAlg: crypto.SHA1}, {Index: 16, Digest: bogus, DigestAlg: crypto.SHA256}}, true},
	} {
		if _, err := el.VerifyAll(tc.pcrs); (err != nil) != tc.wantErr {
			t.Errorf("%s: VerifyAll() err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestVerifyAllIgnoresSyntheticEvents(t *testing.T) {
	alg := crypto.SHA256
	extend := func(parts ...[]byte) []byte {
		h := alg.New()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}

	realDigest := sha256.Sum256([]byte("real event"))
	syntheticDigest := sha256.Sum256([]byte(ebsInvocation))
	zero := make([]byte, alg.Size())

	// PCR 5 holds one measured event; PCR 6 holds only a workaround-injected
	// synthetic event.
	log := &EventLog{
		Algs: []HashAlg{HashSHA256},
		rawEvents: []rawEvent{
			{sequence: 0, index: 5, typ: 1, digests: []digest{{hash: alg, data: realDigest[:]}}},
			{sequence: 1, index: 6, typ: eventTypeEFIAction, synthetic: true, digests: []digest{{hash: alg, data: syntheticDigest[:]}}},
		},
	}

	pcr5 := PCR{Index: 5, Digest: extend(zero, realDigest[:]), DigestAlg: alg}
	pcr6Replayed := PCR{Index: 6, Digest: extend(zero, syntheticDigest[:]), DigestAlg: alg}

	// Verify accepts the synthetic replay, but flags the event.
	events, err := log.Verify([]PCR{pcr5, pcr6Replayed})
	if err != nil {
		t.Fatalf("Verify() failed: %v", err)
	}
	var sawSynthetic bool
	for _, ev := range events {
		if ev.Index == 6 && ev.Synthetic {
			sawSynthetic = true
		}
	}
	if !sawSynthetic {
		t.Fatalf("Verify() did not surface the synthetic event")
	}

	// VerifyAll must report PCR 6 unexplained even though Verify replayed it.
	_, err = log.VerifyAll([]PCR{pcr5, pcr6Replayed})
	if err == nil {
		t.Fatalf("VerifyAll() treated a synthetic-only PCR as explained")
	}
	rErr, ok := err.(ReplayError)
	if !ok {
		t.Fatalf("VerifyAll() error = %T, want ReplayError", err)
	}
	if !rErr.affected(6) || rErr.affected(5) {
		t.Fatalf("VerifyAll() invalid PCRs = %v, want only [6]", rErr.InvalidPCRs)
	}
}

func TestStartupLocalityEvent(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    rawEvent
		want byte
		ok   bool
	}{
		{"locality 3", rawEvent{typ: eventTypeNoAction, data: []byte("StartupLocality\x00\x03")}, 3, true},
		{"locality 5", rawEvent{typ: eventTypeNoAction, data: []byte("StartupLocality\x00\x05")}, 0, false},
		{"missing NUL", rawEvent{typ: eventTypeNoAction, data: []byte("StartupLocality\x03\x03")}, 0, false},
		{"wrong PCR", rawEvent{index: 1, typ: eventTypeNoAction, data: []byte("StartupLocality\x00\x03")}, 0, false},
		{"not no-action", rawEvent{typ: 1, data: []byte("StartupLocality\x00\x03")}, 0, false},
	} {
		if got, ok := startupLocalityEvent(tc.e); got != tc.want || ok != tc.ok {
			t.Errorf("%s: startupLocalityEvent() = %d, %v, want %d, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
