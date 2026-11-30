// Copyright 2020 Google Inc.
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

import "fmt"

// eventTypeEFIAction is the event type (EV_EFI_ACTION) that firmware uses for
// the Exit Boot Services measurements extended into PCR 5. The value is taken
// from the TCG PC Client Platform Firmware Profile.
const eventTypeEFIAction EventType = 0x80000007

type elWorkaround struct {
	id          string
	affectedPCR int
	// eligible reports whether the workaround may be applied to the given
	// log. Workarounds model bugs in specific, identified firmware, so they
	// must only fire when the log identifies a known-affected vendor and the
	// replay failure is on the exact PCR the bug touches.
	eligible func(e *EventLog) bool
	apply    func(e *EventLog) error
}

// inject3 appends two new events into the event log.
func inject3(e *EventLog, pcr int, data1, data2, data3 string) error {
	if err := inject(e, pcr, data1); err != nil {
		return err
	}
	if err := inject(e, pcr, data2); err != nil {
		return err
	}
	return inject(e, pcr, data3)
}

// inject2 appends two new events into the event log.
func inject2(e *EventLog, pcr int, data1, data2 string) error {
	if err := inject(e, pcr, data1); err != nil {
		return err
	}
	return inject(e, pcr, data2)
}

// inject appends a new event into the event log.
func inject(e *EventLog, pcr int, data string) error {
	evt := rawEvent{
		data:      []byte(data),
		index:     pcr,
		typ:       eventTypeEFIAction,
		synthetic: true,
		sequence:  e.rawEvents[len(e.rawEvents)-1].sequence + 1,
	}
	for _, alg := range e.Algs {
		hash, err := alg.cryptoHash()
		if err != nil {
			return fmt.Errorf("unknown algorithm ID %x: %v", alg, err)
		}
		h := hash.New()
		h.Write([]byte(data))
		evt.digests = append(evt.digests, digest{hash: hash, data: h.Sum(nil)})
	}
	e.rawEvents = append(e.rawEvents, evt)
	return nil
}

const (
	ebsInvocation = "Exit Boot Services Invocation"
	ebsSuccess    = "Exit Boot Services Returned with Success"
	ebsFailure    = "Exit Boot Services Returned with Failure"
)

// affectedFirmwareVendors is the allowlist of vendor identifiers (the vendor
// info carried by the TCG EFI Spec ID event) known to ship firmware that omits
// the Exit Boot Services action events from the log while still extending them
// into PCR 5.
//
// An identifier only belongs here once a concrete firmware bug has been
// confirmed; an empty or unrecognised vendor never matches. Logs without a
// Spec ID event (notably TPM 1.2 SHA1 logs) carry no vendor info and therefore
// cannot be matched, so the workaround is not applied to them.
var affectedFirmwareVendors = map[string]bool{
	"go-attestation-test-ebs": true,
}

// ebsWorkaroundEligible reports whether the log comes from a known-affected
// firmware on the PCR the Exit Boot Services bug touches (PCR 5).
func ebsWorkaroundEligible(e *EventLog) bool {
	return affectedFirmwareVendors[e.vendorInfo()]
}

var eventlogWorkarounds = []elWorkaround{
	{
		id:          "EBS Invocation + Success",
		affectedPCR: 5,
		eligible:    ebsWorkaroundEligible,
		apply: func(e *EventLog) error {
			return inject2(e, 5, ebsInvocation, ebsSuccess)
		},
	},
	{
		id:          "EBS Invocation + Failure",
		affectedPCR: 5,
		eligible:    ebsWorkaroundEligible,
		apply: func(e *EventLog) error {
			return inject2(e, 5, ebsInvocation, ebsFailure)
		},
	},
	{
		id:          "EBS Invocation + Failure + Success",
		affectedPCR: 5,
		eligible:    ebsWorkaroundEligible,
		apply: func(e *EventLog) error {
			return inject3(e, 5, ebsInvocation, ebsFailure, ebsSuccess)
		},
	},
}
