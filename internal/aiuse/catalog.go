package aiuse

import (
	"bytes"
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
)

// known is a provider, a library or an agent, with what gives it away.
type known struct {
	kind Kind
	name string
	// marks count anywhere in a file: names of packages, servers and settings that
	// mean nothing else.
	marks []string
	// packages count only where code imports them, or where a project asks for
	// them, because they are also usual words. A "js:" or "py:" in front says that
	// only one language has it.
	packages []string
}

var catalog = []known{
	{Provider, "Amazon Bedrock", []string{"bedrock-runtime", "BedrockRuntimeClient", "AnthropicBedrock", "@ai-sdk/amazon-bedrock"}, []string{"langchain_aws", "langchain-aws"}},
	{Provider, "Anthropic", []string{"@anthropic-ai/sdk", "@ai-sdk/anthropic", "@langchain/anthropic", "anthropic-sdk-go", "com.anthropic", "api.anthropic.com", "ANTHROPIC_API_KEY"}, []string{"anthropic", "langchain_anthropic", "langchain-anthropic"}},
	{Provider, "Azure OpenAI", []string{"AzureOpenAI", "AsyncAzureOpenAI", "Azure.AI.OpenAI", "@ai-sdk/azure", "openai.azure.com", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT"}, nil},
	{Provider, "Cerebras", []string{"@cerebras/cerebras_cloud_sdk", "@ai-sdk/cerebras", "api.cerebras.ai", "CEREBRAS_API_KEY"}, []string{"py:cerebras"}},
	{Provider, "Cloudflare Workers AI", []string{"workers-ai-provider", "gateway.ai.cloudflare.com"}, nil},
	{Provider, "Cohere", []string{"cohere-ai", "@ai-sdk/cohere", "api.cohere.com", "api.cohere.ai", "COHERE_API_KEY"}, []string{"py:cohere"}},
	{Provider, "DeepSeek", []string{"@ai-sdk/deepseek", "api.deepseek.com", "DEEPSEEK_API_KEY"}, nil},
	{Provider, "Fireworks AI", []string{"@ai-sdk/fireworks", "api.fireworks.ai", "FIREWORKS_API_KEY"}, nil},
	{Provider, "GitHub Models", []string{"actions/ai-inference", "models.github.ai", "models.inference.ai.azure.com"}, nil},
	{Provider, "Google Gemini", []string{"@google/genai", "@google/generative-ai", "@ai-sdk/google", "google.generativeai", "google-generativeai", "google.golang.org/genai", "generativelanguage.googleapis.com", "GEMINI_API_KEY"}, []string{"google.genai", "google-genai", "langchain_google_genai", "langchain-google-genai"}},
	{Provider, "Google Vertex AI", []string{"@google-cloud/vertexai", "@google-cloud/aiplatform", "@ai-sdk/google-vertex", "google-cloud-aiplatform", "aiplatform.googleapis.com", "AnthropicVertex"}, []string{"py:vertexai", "langchain_google_vertexai", "langchain-google-vertexai"}},
	{Provider, "Groq", []string{"groq-sdk", "@ai-sdk/groq", "api.groq.com", "GROQ_API_KEY"}, []string{"py:groq", "langchain_groq", "langchain-groq"}},
	{Provider, "Hugging Face", []string{"@huggingface/inference", "api-inference.huggingface.co", "router.huggingface.co"}, nil},
	{Provider, "LLM Gateway", []string{"api.llmgateway.io", "LLM_GATEWAY_API_KEY", "@llmgateway/ai-sdk-provider"}, nil},
	{Provider, "Mistral AI", []string{"@mistralai/mistralai", "@ai-sdk/mistral", "api.mistral.ai", "MISTRAL_API_KEY"}, []string{"mistralai", "langchain_mistralai", "langchain-mistralai"}},
	{Provider, "Ollama", []string{"OLLAMA_HOST", "OLLAMA_BASE_URL", "localhost:11434", "127.0.0.1:11434"}, []string{"ollama", "langchain_ollama", "langchain-ollama"}},
	{Provider, "OpenAI", []string{"@ai-sdk/openai", "@langchain/openai", "openai/openai-go", "sashabaranov/go-openai", "com.openai", "async-openai", "openai-php/client", "openai-php/laravel", "api.openai.com", "OPENAI_API_KEY"}, []string{"openai", "langchain_openai", "langchain-openai", "ruby-openai"}},
	{Provider, "OpenRouter", []string{"@openrouter/ai-sdk-provider", "openrouter.ai", "OPENROUTER_API_KEY"}, nil},
	{Provider, "Perplexity", []string{"@ai-sdk/perplexity", "api.perplexity.ai", "PERPLEXITY_API_KEY"}, nil},
	{Provider, "Replicate", []string{"api.replicate.com", "REPLICATE_API_TOKEN", "@ai-sdk/replicate"}, []string{"replicate"}},
	{Provider, "Together AI", []string{"together-ai", "@ai-sdk/togetherai", "api.together.xyz", "api.together.ai", "TOGETHER_API_KEY"}, []string{"py:together"}},
	{Provider, "Vercel AI Gateway", []string{"ai-gateway.vercel.sh", "@ai-sdk/gateway", "AI_GATEWAY_API_KEY"}, nil},
	{Provider, "xAI", []string{"@ai-sdk/xai", "api.x.ai", "XAI_API_KEY"}, []string{"xai_sdk", "xai-sdk"}},

	{Library, "AutoGen", []string{"autogen_agentchat", "autogen-agentchat", "pyautogen"}, []string{"py:autogen"}},
	{Library, "Claude Agent SDK", []string{"@anthropic-ai/claude-agent-sdk", "claude_agent_sdk", "claude-agent-sdk"}, nil},
	{Library, "CrewAI", nil, []string{"py:crewai"}},
	{Library, "DSPy", nil, []string{"py:dspy"}},
	{Library, "Google Agent Development Kit", []string{"google.adk", "google-adk", "@google/adk"}, nil},
	{Library, "Haystack", []string{"haystack-ai"}, []string{"py:haystack"}},
	{Library, "LangChain", []string{"@langchain/core", "@langchain/community", "tmc/langchaingo"}, []string{"langchain", "langchain_core", "langchain-core", "langchain_community", "langchain-community"}},
	{Library, "LangChain4j", []string{"dev.langchain4j"}, nil},
	{Library, "LangGraph", []string{"@langchain/langgraph"}, []string{"langgraph"}},
	{Library, "LiteLLM", nil, []string{"litellm"}},
	{Library, "LlamaIndex", []string{"llama_index", "llama-index", "@llamaindex/core"}, []string{"llamaindex"}},
	{Library, "Mastra", []string{"@mastra/core"}, nil},
	{Library, "Model Context Protocol", []string{"@modelcontextprotocol/sdk", "modelcontextprotocol/go-sdk", "mark3labs/mcp-go", "io.modelcontextprotocol", "ModelContextProtocol.Server"}, []string{"py:mcp", "fastmcp"}},
	{Library, "OpenAI Agents SDK", []string{"@openai/agents", "openai-agents"}, nil},
	{Library, "Pydantic AI", []string{"pydantic_ai", "pydantic-ai", "pydantic-ai-slim"}, nil},
	{Library, "Semantic Kernel", []string{"semantic_kernel", "semantic-kernel", "Microsoft.SemanticKernel"}, nil},
	{Library, "smolagents", nil, []string{"smolagents"}},
	{Library, "Spring AI", []string{"org.springframework.ai"}, nil},
	{Library, "Strands Agents", []string{"strands-agents"}, []string{"py:strands"}},
	{Library, "Vercel AI SDK", []string{"@ai-sdk/react", "@ai-sdk/provider"}, []string{"js:ai"}},

	{Agent, "Aider", []string{"aider-chat"}, nil},
	{Agent, "Claude Code", []string{"@anthropic-ai/claude-code", "anthropics/claude-code-action", "anthropics/claude-code-base-action"}, nil},
	{Agent, "Codex", []string{"@openai/codex", "@openai/codex-sdk", "openai/codex-action"}, nil},
	{Agent, "Gemini CLI", []string{"@google/gemini-cli", "google-github-actions/run-gemini-cli"}, nil},
	{Agent, "OpenCode", []string{"opencode-ai", "sst/opencode", "anomalyco/opencode"}, nil},
}

// Files and folders that belong to one agent, or in the case of AGENTS.md to many.
// One with a slash is the end of a path.
var (
	agentFiles = map[string]string{
		"agents.md": "any that reads AGENTS.md", "claude.md": "Claude Code", "gemini.md": "Gemini CLI", ".github/copilot-instructions.md": "GitHub Copilot",
		".cursorrules": "Cursor", ".windsurfrules": "Windsurf", ".clinerules": "Cline", ".aider.conf.yml": "Aider", ".goosehints": "Goose",
		"opencode.json": "OpenCode", "opencode.jsonc": "OpenCode",
	}
	agentFolders = map[string]string{
		".claude": "Claude Code", ".codex": "Codex", ".gemini": "Gemini CLI", ".cursor": "Cursor", ".windsurf": "Windsurf", ".clinerules": "Cline",
		".roo": "Roo Code", ".junie": "Junie", ".kiro": "Kiro", ".continue": "Continue", ".amazonq": "Amazon Q", ".opencode": "OpenCode",
		".github/instructions": "GitHub Copilot", ".github/agents": "GitHub Copilot",
	}
)

// agentOf returns the agent that a file or folder is for, or "".
func agentOf(name string, folder bool) string {
	names := agentFiles
	if folder {
		names = agentFolders
	}
	name = strings.ToLower(name)
	base := path.Base(name)
	return cmp.Or(names[base], names[path.Join(path.Base(path.Dir(name)), base)])
}

var (
	// code has the endings of files that a program or a person's settings are in.
	// Texts for people, such as Markdown, only talk about AI.
	code = strings.Fields(`.py .pyi .ipynb .js .jsx .mjs .cjs .ts .tsx .mts .cts .vue .svelte .astro .go .java .kt .kts .scala .groovy .gradle
		.rb .php .cs .fs .vb .csproj .fsproj .rs .swift .dart .ex .exs .c .cc .cpp .h .hpp .m .mm .lua .pl .r .jl .sh .bash .zsh .ps1 .bat
		.json .jsonc .json5 .yml .yaml .toml .ini .cfg .conf .properties .xml .tf .tfvars .hcl .env .example .sample .template .in`)
	codeNames = strings.Fields("dockerfile containerfile makefile justfile procfile gemfile rakefile pipfile go.mod jenkinsfile .envrc")
	lists     = strings.Fields("package-lock.json npm-shrinkwrap.json pnpm-lock.yaml composer.lock go.sum bun.lock pipfile.lock packages.lock.json")
)

// searched reports whether hits looks into a file. A lockfile also has what only
// other packages use.
func searched(name string) bool {
	base := strings.ToLower(path.Base(name))
	switch {
	case slices.Contains(lists, base), strings.HasSuffix(base, ".min.js"), strings.HasSuffix(base, ".lock"):
		return false
	case slices.Contains(codeNames, base), strings.HasPrefix(base, ".env"), strings.HasPrefix(base, "dockerfile."), inventory.RequirementsFile(name):
		return true
	}
	return slices.Contains(code, path.Ext(base))
}

// hit is a use at an offset in a file.
type hit struct {
	use Use
	at  int
}

var (
	packages = everyPackage()

	// Where code imports a package, or a project asks for one.
	imported = regexp.MustCompile(`(?:\bfrom|\bimport|\brequire\s*\(|\bimport\s*\()\s*["']([^"'\s]{1,100})["']`)
	inPython = regexp.MustCompile(`(?m)^[ \t]*(?:from|import)[ \t]+([\w.]{1,100})(?:[ \t]+import[ \t]+(\w+))?`)
	inNPM    = regexp.MustCompile(`[{,]\s*"([^"\s]{1,100})"\s*:\s*"`)
	inTOML   = regexp.MustCompile(`(?m)["']([\w.-]{1,100})(?:\[[^\]"']*\])?\s*(?:[=<>~!;@][^"'\n]*)?["']|^([\w.-]{1,100})\s*=`)
	inList   = regexp.MustCompile(`(?m)^[ \t]*([\w.-]{1,100})(?:\[[^\]\n]*\])?[ \t]*(?:[=<>~!;@#]|\r?$)`)
	inRuby   = regexp.MustCompile(`(?m)^[ \t]*(?:gem|require)[ (]+["']([\w./-]{1,100})["']`)

	// families is how the names of models start, for a quick look before the slow one.
	families = strings.Fields("gpt- claude- gemini- gemma llama mistral- mixtral- codestral- devstral- magistral- ministral- deepseek- qwen qwq- grok- command- kimi-k " +
		"glm- phi- text-embedding- embed- voyage- whisper- dall-e- -mini -pro -preview -deep")
	// models has the names that providers give to their models. A new version of
	// one fits as well.
	models = regexp.MustCompile("(?m)(?:^|[\\s\"'`=:/,(\\[>|])(" +
		`(?:gpt-(?:\d|oss|image|realtime|audio)|chatgpt-|claude-(?:\d|instant|[a-z]+-\d)|gemini-(?:\d|pro|flash)|gemma-?\d|llama-?\d|codellama|` +
		`(?:open-)?mi[sx]tral-|(?:code|dev|magi|mini)stral-|deepseek-(?:chat|coder|reasoner|[rv]\d)|qwen-?\d|qwen-(?:max|plus|turbo)|qwq-|grok-(?:\d|beta|code)|` +
		`command-[ar]\b|kimi-k\d|glm-\d|phi-\d|text-embedding-|embed-(?:english|multilingual)-|voyage-\d|whisper-\d|dall-e-\d|o\d-(?:mini|pro|preview|deep))` +
		`[\w.:-]{0,60})`)
)

// hits returns what a file uses. One thing can be there more than once.
func hits(name string, data []byte) []hit {
	var found []hit
	for i := range catalog {
		for _, mark := range catalog[i].marks {
			if at := alone(data, mark); at >= 0 {
				found = append(found, hit{catalog[i].use(), at})
			}
		}
	}
	if slices.ContainsFunc(families, func(start string) bool { return bytes.Contains(data, []byte(start)) }) {
		for _, at := range models.FindAllSubmatchIndex(data, -1) {
			text := strings.TrimRight(string(data[at[2]:at[3]]), ".:-_")
			file := slices.Contains([]string{".js", ".ts", ".py", ".md", ".json"}, path.Ext(text))
			if !file && strings.ContainsAny(text, "-0123456789") {
				found = append(found, hit{Use{Kind: Model, Name: text}, at[2]})
			}
		}
	}
	add := func(language, text string, at int) {
		if one := cmp.Or(packages[language+":"+text], packages[text]); one != nil {
			found = append(found, hit{one.use(), at})
		}
	}
	each := func(pattern *regexp.Regexp, use func(groups []string, at int)) {
		for _, at := range pattern.FindAllSubmatchIndex(data, -1) {
			groups, first := make([]string, len(at)/2), -1
			for i := 1; i < len(groups); i++ {
				if at[2*i] >= 0 {
					groups[i] = string(data[at[2*i]:at[2*i+1]])
					if first < 0 {
						first = at[2*i]
					}
				}
			}
			use(groups, first)
		}
	}
	base := strings.ToLower(path.Base(name))
	switch extension := path.Ext(base); {
	case base == "package.json":
		each(inNPM, func(groups []string, at int) { add("js", groups[1], at) })
	case extension == ".py", extension == ".pyi", extension == ".ipynb":
		python := data
		if extension == ".ipynb" { // each line of the code is a text in a list
			python = bytes.ReplaceAll(data, []byte(`"`), []byte("\n"))
		}
		data = python
		each(inPython, func(groups []string, at int) {
			first, _, _ := strings.Cut(groups[1], ".")
			for _, module := range []string{groups[1] + "." + groups[2], groups[1], first} {
				if packages["py:"+module] != nil || packages[module] != nil {
					add("py", module, at)
					return
				}
			}
		})
		if base == "setup.py" {
			each(inTOML, func(groups []string, at int) { add("py", groups[1], at) })
		}
	case extension == ".toml", base == "pipfile", base == "setup.cfg":
		each(inTOML, func(groups []string, at int) { add("py", cmp.Or(groups[1], groups[2]), at) })
	case inventory.RequirementsFile(name):
		each(inList, func(groups []string, at int) { add("py", groups[1], at) })
	case extension == ".rb", base == "gemfile":
		each(inRuby, func(groups []string, at int) { add("rb", groups[1], at) })
	case slices.Contains([]string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}, extension):
		each(imported, func(groups []string, at int) {
			parts := strings.SplitN(groups[1], "/", 3)
			if strings.HasPrefix(groups[1], "@") && len(parts) > 1 {
				add("js", parts[0]+"/"+parts[1], at)
			} else {
				add("js", parts[0], at)
			}
		})
	}
	return found
}

func (k *known) use() Use { return Use{Kind: k.kind, Name: k.name} }

// alone returns where a mark first is a whole name, and not a part of a longer
// one, or -1.
func alone(data []byte, mark string) int {
	part := func(at int) bool {
		if at < 0 || at >= len(data) {
			return false
		}
		b := data[at]
		return b == '_' || b == '-' || '0' <= b && b <= '9' || 'a' <= b|0x20 && b|0x20 <= 'z'
	}
	for from := 0; ; {
		at := bytes.Index(data[from:], []byte(mark))
		if at < 0 {
			return -1
		}
		if at += from; !part(at-1) && !part(at+len(mark)) {
			return at
		}
		from = at + len(mark)
	}
}

func everyPackage() map[string]*known {
	owners := map[string]*known{}
	for i := range catalog {
		for _, name := range catalog[i].packages {
			owners[name] = &catalog[i]
		}
	}
	return owners
}
