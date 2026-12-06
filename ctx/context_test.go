package ctx

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestFromQuery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/?name=test&ids=1&ids=2", nil)

	got := FromQuery(c)
	if v, ok := got.GetString("name"); !ok || v != "test" {
		t.Fatalf("name = (%q, %v), want (test, true)", v, ok)
	}
	if ids, ok := got.GetStringSlice("ids"); !ok || len(ids) != 2 || ids[0] != "1" || ids[1] != "2" {
		t.Fatalf("ids = (%v, %v), want ([1 2], true)", ids, ok)
	}
}

func TestContextAccessors(t *testing.T) {
	c := FromMap(map[string]interface{}{
		"str":   "hello",
		"num":   42,
		"flt":   3.14,
		"yes":   true,
		"no":    false,
		"slice": []string{"a", "b"},
	}).Set("extra", "ok")

	if !c.Has("extra") || c.Has("missing") {
		t.Fatalf("Has mismatch: extra=%v missing=%v", c.Has("extra"), c.Has("missing"))
	}
	if v, ok := c.Get("extra"); !ok || v != "ok" {
		t.Fatalf("Get(extra) = (%v, %v)", v, ok)
	}
	if v, ok := c.Get("missing"); ok || v != nil {
		t.Fatalf("Get(missing) = (%v, %v)", v, ok)
	}
	if s, ok := c.GetString("str"); !ok || s != "hello" {
		t.Fatalf("GetString(str) = (%q, %v)", s, ok)
	}
	if s, ok := c.GetString("num"); ok || s != "" {
		t.Fatalf("GetString(num) = (%q, %v)", s, ok)
	}
	if n, ok := c.GetInt("num"); !ok || n != 42 {
		t.Fatalf("GetInt(num) = (%d, %v)", n, ok)
	}
	if n, ok := c.GetInt("str"); ok || n != 0 {
		t.Fatalf("GetInt(str) = (%d, %v)", n, ok)
	}
	if f, ok := c.GetFloat("flt"); !ok || f != 3.14 {
		t.Fatalf("GetFloat(flt) = (%v, %v)", f, ok)
	}
	if f, ok := c.GetFloat("str"); ok || f != 0 {
		t.Fatalf("GetFloat(str) = (%v, %v)", f, ok)
	}
	if b, ok := c.GetBool("yes"); !ok || !b {
		t.Fatalf("GetBool(yes) = (%v, %v)", b, ok)
	}
	if b, ok := c.GetBool("no"); !ok || b {
		t.Fatalf("GetBool(no) = (%v, %v)", b, ok)
	}
	if b, ok := c.GetBool("str"); ok || b {
		t.Fatalf("GetBool(str) = (%v, %v)", b, ok)
	}
	if s, ok := c.GetStringSlice("slice"); !ok || len(s) != 2 || s[0] != "a" {
		t.Fatalf("GetStringSlice(slice) = (%v, %v)", s, ok)
	}
	if s, ok := c.GetStringSlice("str"); ok || s != nil {
		t.Fatalf("GetStringSlice(str) = (%v, %v)", s, ok)
	}
}
