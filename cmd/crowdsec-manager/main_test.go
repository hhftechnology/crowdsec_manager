package main

import "testing"

func TestProofNeverMerge(t *testing.T) {
	t.Fatal("proof: a failing test must block the merge")
}
