package main

import (
	"testing"

	"webshell-guard/internal/rules"
)

// TestEmbeddedSharedRulesParse 保证 rules/shared-rules.yaml 语法正确，
// 否则内嵌共享规则会在运行时被静默忽略。
func TestEmbeddedSharedRulesParse(t *testing.T) {
	defs, err := rules.ParseBuiltinRulesData(sharedRulesYAML)
	if err != nil {
		t.Fatalf("rules/shared-rules.yaml 解析失败: %v", err)
	}
	for _, d := range defs {
		if d.ID == "" {
			t.Fatalf("内嵌共享规则存在空 ID: %+v", d)
		}
	}
}
