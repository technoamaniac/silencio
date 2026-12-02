package protobuf

import (
	"slices"
	"testing"
)

func TestParseFieldPath(t *testing.T) {
	tests := []struct {
		in      string
		want    fieldPath
		wantErr bool
	}{
		{in: "7", want: fieldPath{7}},
		{in: "12.3", want: fieldPath{12, 3}},
		{in: " 1.50.16 ", want: fieldPath{1, 50, 16}},
		{in: "", wantErr: true},
		{in: "0", wantErr: true},
		{in: "1..2", wantErr: true},
		{in: "-1", wantErr: true},
		{in: "a.b", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseFieldPath(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseFieldPath(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			}

			if !slices.Equal(got, tt.want) {
				t.Errorf("parseFieldPath(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}
