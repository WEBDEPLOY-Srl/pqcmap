// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"reflect"
	"testing"
)

func TestRunLogDeduplicatesRepeatedNotices(t *testing.T) {
	log := &runLog{}
	log.notice("config unavailable: %s", "/etc/postfix/main.cf")
	log.notice("config unavailable: %s", "/etc/postfix/main.cf")
	log.notice("other config unavailable")
	want := []string{"config unavailable: /etc/postfix/main.cf", "other config unavailable"}
	if !reflect.DeepEqual(log.notices, want) {
		t.Fatalf("notices=%q; want %q", log.notices, want)
	}
}
