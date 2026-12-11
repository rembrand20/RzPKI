package main

import "testing"

func TestExpandTargets(t *testing.T) {
	ps, err := expandTargets([]string{"192.168.2.0/30", "10.0.0.5-7", "nas.thuis.lan", "pve01.thuis.lan:8006", "# commentaar", ""}, []int{443, 8443})
	if err != nil {
		t.Fatal(err)
	}
	// /30: 2 hosts x 2 poorten, 5-7: 3 x 2, naam: 2, naam:poort: 1
	if len(ps) != 4+6+2+1 {
		t.Fatalf("verwacht 13, kreeg %d", len(ps))
	}
	exp := 0
	for _, p := range ps {
		if p.explicit {
			exp++
		}
	}
	if exp != 3 {
		t.Fatalf("verwacht 3 vaste adressen, kreeg %d", exp)
	}
	for _, bad := range []string{"192.168.0.0/8", "10.0.0.9-3", "a b", "host:99999", "2001:db8::/64"} {
		if _, err := expandTargets([]string{bad}, []int{443}); err == nil {
			t.Errorf("%q had geweigerd moeten worden", bad)
		}
	}
}
