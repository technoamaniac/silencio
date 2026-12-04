package db

import (
	"reflect"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

// newAds returns a remote ruleset that was downloaded, and newBroken one that never was.
func newAds() *models.RemoteRuleset {
	return &models.RemoteRuleset{
		URL: "https://lists.example.com/ads.txt", Key: "ads-1a2b3c4d", ETag: `"v1"`, LastModified: "Wed, 02 Dec 2026 10:00:00 GMT",
		LastChecked: at(seen), LastChanged: at(seen.Add(-time.Hour)), Bytes: 2048,
	}
}

func newBroken() *models.RemoteRuleset {
	return &models.RemoteRuleset{URL: "https://example.org/broken.txt", Key: "broken-00000000", Error: "server answered 404 Not Found"}
}

func TestRemoteRulesetsUpdate(t *testing.T) {
	c := newClient(t)
	ads, broken := newAds(), newBroken()

	if got, err := c.RemoteRulesets.GetRemoteRulesets(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("GetRemoteRulesets() on a new database = %+v, %v, want none", got, err)
	}

	if _, err := c.RemoteRulesets.Update(t.Context(), []*models.RemoteRuleset{broken, ads}); err != nil {
		t.Fatal(err)
	}

	// Stored ones come back by URL, with the times they were saved with and none where there were none.
	want := []*models.RemoteRuleset{broken, ads}
	if got, err := c.RemoteRulesets.GetRemoteRulesets(t.Context()); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("GetRemoteRulesets() = %+v, %v, want %+v", got, err, want)
	}

	// One that is stored is replaced, and the other is left alone.
	ads.Bytes, ads.ETag = 4096, `"v2"`
	if _, err := c.RemoteRulesets.Update(t.Context(), []*models.RemoteRuleset{ads}); err != nil {
		t.Fatal(err)
	}

	if got, err := c.RemoteRulesets.GetRemoteRulesets(t.Context()); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("GetRemoteRulesets() after Update = %+v, %v, want %+v", got, err, want)
	}

	if _, err := c.RemoteRulesets.Update(t.Context(), []*models.RemoteRuleset{{URL: "https://example.com/x.txt"}}); fault.KindOf(err) != fault.Invalid {
		t.Errorf("Update() of a ruleset without a key = %v, want invalid", err)
	}
}

func TestRemoteRulesetsDelete(t *testing.T) {
	c := newClient(t)
	if _, err := c.RemoteRulesets.Update(t.Context(), []*models.RemoteRuleset{newAds(), newBroken()}); err != nil {
		t.Fatal(err)
	}

	if err := c.RemoteRulesets.Delete(t.Context(), newAds().URL); err != nil {
		t.Fatal(err)
	}

	if err := c.RemoteRulesets.Delete(t.Context(), newAds().URL); fault.KindOf(err) != fault.NotFound {
		t.Errorf("Delete() of a ruleset that is not stored = %v, want not found", err)
	}

	if got, err := c.RemoteRulesets.GetRemoteRulesets(t.Context()); err != nil || !reflect.DeepEqual(got, []*models.RemoteRuleset{newBroken()}) {
		t.Errorf("GetRemoteRulesets() after deleting = %+v, %v, want only the broken one", got, err)
	}
}
