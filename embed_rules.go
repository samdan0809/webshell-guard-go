package main

import (
	_ "embed"
	"log"

	"webshell-guard/internal/rules"
)

// sharedRulesYAML 随程序发布的共享规则（仓库 rules/shared-rules.yaml）。
//
// 分发方式：规则维护者编辑该文件后发版，各客户端通过程序自升级即可拿到新规则，
// 无需每台机器单独配置 git/raw 同步。需要单机微调时用面板「自定义规则」
// （写入 rules_custom.yaml，优先级高于内置/共享规则）。
//
//go:embed rules/shared-rules.yaml
var sharedRulesYAML []byte

// loadEmbeddedSharedRules 解析内嵌共享规则；模板为空时返回 nil。
func loadEmbeddedSharedRules() []rules.BuiltinDef {
	defs, err := rules.ParseBuiltinRulesData(sharedRulesYAML)
	if err != nil {
		log.Printf("[rules-shared] 内嵌共享规则解析失败, 已忽略: %v", err)
		return nil
	}
	return defs
}
