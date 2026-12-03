package cmd

import (
	"strings"
	"testing"

	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
)

func TestRecordArgsPublishTheProxyPort(t *testing.T) {
	args := strings.Join(recordArgs(&compose.Compose{}, "shop"), " ")
	for _, want := range []string{"--profile proxy", "run --rm --service-ports capture-proxy shop"} {
		if !strings.Contains(args, want) {
			t.Fatalf("argv %q lacks %q", args, want)
		}
	}
}
