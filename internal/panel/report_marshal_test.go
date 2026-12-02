package panel

import (
	"encoding/json"
	"strconv"
	"testing"
)

// TestIntKeyMapMarshalsLikeStringKeys pins the assumption the report-path
// optimization relies on: encoding/json stringifies integer map keys, so
// passing int-keyed maps straight into the report payload produces exactly
// the same wire format as the old strconv-based copies.
func TestIntKeyMapMarshalsLikeStringKeys(t *testing.T) {
	traffic := map[int][2]int64{1: {10, 20}, 2: {30, 40}}
	alive := map[int][]string{1: {"1.1.1.1"}, 2: {"2.2.2.2", "3.3.3.3"}}
	online := map[int]int{1: 1, 2: 2}

	intKeyed, err := json.Marshal(map[string]interface{}{
		"traffic": traffic,
		"alive":   alive,
		"online":  online,
	})
	if err != nil {
		t.Fatal(err)
	}

	strKeyed, err := json.Marshal(map[string]interface{}{
		"traffic": strconvMapTraffic(traffic),
		"alive":   strconvMapAlive(alive),
		"online":  strconvMapOnline(online),
	})
	if err != nil {
		t.Fatal(err)
	}

	if string(intKeyed) != string(strKeyed) {
		t.Fatalf("wire format differs:\n int-keyed:   %s\n string-keyed: %s", intKeyed, strKeyed)
	}
}

func strconvMapTraffic(in map[int][2]int64) map[string][2]int64 {
	out := make(map[string][2]int64, len(in))
	for uid, d := range in {
		out[strconv.Itoa(uid)] = d
	}
	return out
}

func strconvMapAlive(in map[int][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for uid, ips := range in {
		out[strconv.Itoa(uid)] = ips
	}
	return out
}

func strconvMapOnline(in map[int]int) map[string]int {
	out := make(map[string]int, len(in))
	for uid, c := range in {
		out[strconv.Itoa(uid)] = c
	}
	return out
}
