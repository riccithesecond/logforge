package agent

import (
	"errors"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"

	"github.com/riccithesecond/logforge/internal/config"
)

// DeepSeekBaseURL serves DeepSeek models over the Anthropic Messages format:
// https://api-docs.deepseek.com/guides/anthropic_api
const DeepSeekBaseURL = "https://api.deepseek.com/anthropic"

// NewDeepSeekClient ignores every ANTHROPIC_* variable and login profile, so
// Claude credentials and custom headers are never sent to DeepSeek.
func NewDeepSeekClient(baseURL, apiKey string) anthropic.Client {
	return anthropic.NewClient(option.WithoutEnvironmentDefaults(), option.WithBaseURL(baseURL), option.WithAPIKey(apiKey))
}

// deepSeekParams removes what DeepSeek does not document. It treats adaptive
// thinking as enabled, accepts output_config.effort, and caches by itself.
func deepSeekParams(p *anthropic.BetaMessageNewParams) {
	p.Thinking = anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{}}
	p.Fallbacks = anthropic.BetaFallbacksParamUnion{}
	p.Betas = nil
	p.CacheControl = anthropic.BetaCacheControlEphemeralParam{}
}

// toolParams drops strict and eager streaming for DeepSeek, whose Anthropic
// endpoint documents neither. Dispatch validates every input regardless.
func toolParams(provider string) []anthropic.BetaToolUnionParam {
	tools := BuildToolParams()
	if provider == config.ProviderDeepSeek {
		for _, t := range tools {
			t.OfTool.Strict = param.Opt[bool]{}
			t.OfTool.EagerInputStreaming = param.Opt[bool]{}
		}
	}
	return tools
}

func (r *Runner) providerName() string {
	if r.cfg.Provider == config.ProviderDeepSeek {
		return "DeepSeek"
	}
	return "Claude"
}

var deepSeekWording = strings.NewReplacer(
	"Run `ant auth login` or set ANTHROPIC_API_KEY", "Check DEEPSEEK_API_KEY",
	"CLAUDE_MODEL", "DEEPSEEK_MODEL",
	"Claude", "DeepSeek",
)

// nameProvider makes user-facing turn errors name the API actually in use.
func (r *Runner) nameProvider(err error) error {
	var te *TurnError
	if r.cfg.Provider == config.ProviderDeepSeek && errors.As(err, &te) {
		te.Message = deepSeekWording.Replace(te.Message)
	}
	return err
}
