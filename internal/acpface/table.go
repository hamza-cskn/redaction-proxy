package acpface

// The tables of ACP v1: which methods pass in which direction, and what
// each member of their messages is. They are written from the v1 schema of
// @agentclientprotocol/sdk 2.12.1, stable and unstable, and from what
// claude-agent-acp 0.115.1 really sent. What is in no table does not pass:
// a method is refused, a member is left out.

// kind is what a JSON value is, as the schema has it.
type kind int

const (
	// id is an identifier, an enum, a number or a flag: the other side
	// sends it back or switches on it, so it passes untouched. None is
	// longer than maxID.
	id kind = iota + 1
	// text is prose: redacted toward the agent, resolved toward the editor.
	text
	// file is a file's absolute path, moved between the workspace's two
	// names. Toward the agent one outside the workspace refuses the
	// message; toward the editor it is marked as the agent's.
	file
	// place is a file the editor opens: outside the workspace, the entry
	// that holds it is left out.
	place
	// link is a URI: a file:// one is a file, any other is text.
	link
	// tree is JSON that isn't ACP's (a tool's input and output, a form and
	// its answer): every string leaf in it is text, whatever its key.
	tree
)

// maxID bounds an identifier: the face keeps some (open requests, streams).
const maxID = 512

// obj is an object: its members by name, each with its rule (a kind, an
// obj, a list or a oneOf). A member that is not named is left out.
type obj map[string]any

// list is an array. An element that doesn't pass its rule is left out.
type list struct{ of any }

// oneOf is an object that is one of several, told apart by its member
// named by. One that is none of them does not pass.
type oneOf struct {
	by string
	of map[string]obj
}

// method is a method that passes.
type method struct {
	params any
	// result is nil for a notification. A request's answer is translated
	// by it, on its way back; an error by failure.
	result obj
}

var (
	// block is a content block. No image and no audio: they can't be
	// redacted, and no side is told that the other takes them. A resource
	// is its text; a prompt with a binary one (blob) is refused (acpface.go).
	block = oneOf{"type", map[string]obj{
		"text":          {"type": id, "text": text},
		"resource_link": {"type": id, "uri": link, "name": text, "title": text, "description": text, "mimeType": id, "size": id},
		"resource":      {"type": id, "resource": obj{"uri": link, "text": text, "mimeType": id}},
	}}

	// toolCall is a tool call or an update of one. Of its content, a
	// terminal is the editor's to show by terminal/output, which is
	// refused.
	toolCall = obj{"sessionUpdate": id, "toolCallId": id, "title": text, "name": text, "kind": id, "status": id,
		"rawInput": tree, "rawOutput": tree,
		"locations": list{obj{"path": place, "line": id}},
		"content": list{oneOf{"type", map[string]obj{
			"content": {"type": id, "content": block},
			"diff":    {"type": id, "path": file, "oldText": text, "newText": text},
		}}},
	}

	chunk       = obj{"sessionUpdate": id, "messageId": id, "content": block}
	planEntries = list{obj{"content": text, "priority": id, "status": id}}
	option      = obj{"value": id, "name": text, "description": text}
	configs     = list{obj{"id": id, "name": text, "description": text, "category": id, "type": id, "currentValue": id,
		"options": list{obj{"value": id, "name": text, "description": text, "group": id, "options": list{option}}}}}

	// session is the answer that opens a session.
	session = obj{"sessionId": id, "configOptions": configs,
		"modes": obj{"currentModeId": id, "availableModes": list{obj{"id": id, "name": text, "description": text}}}}

	implementation = obj{"name": text, "title": text, "version": text}

	// failure is a JSON-RPC error, in either direction.
	failure = obj{"code": id, "message": text, "data": tree}
)

// editorMethods is what the editor may ask of the agent.
var editorMethods = map[string]method{
	// initialize is cut to this list in both directions: what the proxy
	// doesn't let pass is not announced either. No fs and no terminal (the
	// agent would read, write and run on the host), no auth (a login is
	// refused), no URL to open, no MCP, no pictures or sound, and nothing a
	// later schema adds. The version is set to 1 (params in acpface.go).
	"initialize": {
		params: obj{"protocolVersion": id, "clientInfo": implementation, "clientCapabilities": obj{
			"plan":        obj{},
			"elicitation": obj{"form": obj{}},
			"session":     obj{"compaction": obj{}, "notices": obj{}, "configOptions": obj{"boolean": obj{}}},
		}},
		result: obj{"protocolVersion": id, "agentInfo": implementation, "agentCapabilities": obj{
			"loadSession":         id,
			"promptCapabilities":  obj{"embeddedContext": id},
			"sessionCapabilities": obj{"list": obj{}, "resume": obj{}, "close": obj{}, "delete": obj{}},
		}},
	},
	// The editor's MCP servers are left out of these three: each is a
	// command of the host's, with its environment, or a URL with headers.
	"session/new":    {obj{"cwd": file}, session},
	"session/load":   {obj{"sessionId": id, "cwd": file}, session},
	"session/resume": {obj{"sessionId": id, "cwd": file}, session},
	"session/list": {obj{"cwd": file, "cursor": id},
		obj{"nextCursor": id, "sessions": list{obj{"sessionId": id, "cwd": file, "title": text, "updatedAt": id}}}},
	"session/close":    {obj{"sessionId": id}, obj{}},
	"session/delete":   {obj{"sessionId": id}, obj{}},
	"session/set_mode": {obj{"sessionId": id, "modeId": id}, obj{}},
	"session/set_config_option": {obj{"sessionId": id, "configId": id, "type": id, "value": id},
		obj{"configOptions": configs}},
	"session/prompt": {obj{"sessionId": id, "prompt": list{block}},
		obj{"stopReason": id, "usage": obj{"totalTokens": id, "inputTokens": id, "outputTokens": id,
			"thoughtTokens": id, "cachedReadTokens": id, "cachedWriteTokens": id}}},
	"session/cancel":   {params: obj{"sessionId": id}},
	"$/cancel_request": {params: obj{"requestId": id}},
}

// agentMethods is what the agent may ask of the editor.
var agentMethods = map[string]method{
	"session/update": {params: obj{"sessionId": id, "update": oneOf{"sessionUpdate", updates}}},
	"session/request_permission": {
		obj{"sessionId": id, "toolCall": toolCall, "options": list{obj{"optionId": id, "name": text, "kind": id}}},
		obj{"outcome": obj{"outcome": id, "optionId": id}}},
	// A form only. In the URL mode the agent picks a URL for the editor to
	// open.
	"elicitation/create": {
		oneOf{"mode", map[string]obj{"form": {"mode": id, "sessionId": id, "toolCallId": id, "requestId": id,
			"message": text, "requestedSchema": tree}}},
		obj{"action": id, "content": tree}},
	"$/cancel_request": {params: obj{"requestId": id}},
}

// updates are the session updates that pass. Text comes in the three
// chunks and in compaction_summary_chunk: acpface.go holds back a marker
// that is cut over them.
var updates = map[string]obj{
	"user_message_chunk":        chunk,
	"agent_message_chunk":       chunk,
	"agent_thought_chunk":       chunk,
	"compaction_summary_chunk":  {"sessionUpdate": id, "compactionId": id, "content": block},
	"tool_call":                 toolCall,
	"tool_call_update":          toolCall,
	"plan":                      {"sessionUpdate": id, "entries": planEntries},
	"plan_removed":              {"sessionUpdate": id, "planId": id},
	"available_commands_update": {"sessionUpdate": id, "availableCommands": list{obj{"name": text, "description": text, "input": obj{"hint": text}}}},
	"current_mode_update":       {"sessionUpdate": id, "currentModeId": id},
	"config_option_update":      {"sessionUpdate": id, "configOptions": configs},
	"session_info_update":       {"sessionUpdate": id, "title": text, "updatedAt": id},
	"usage_update":              {"sessionUpdate": id, "used": id, "size": id, "cost": obj{"amount": id, "currency": id}},
	"notice":                    {"sessionUpdate": id, "severity": id, "title": text, "description": text},
	"compaction_update":         {"sessionUpdate": id, "compactionId": id, "status": id, "error": text, "summary": list{block}},
	"plan_update": {"sessionUpdate": id, "plan": oneOf{"type", map[string]obj{
		"items":    {"type": id, "planId": id, "entries": planEntries},
		"markdown": {"type": id, "planId": id, "content": text, "path": file},
	}}},
}

// refused are the schema's methods that do not pass, by decision. They are
// refused like any method that is in no table; a notice names them, since
// these names are the schema's and not the other side's text.
var refused = map[string]bool{
	// The key comes from the launch's environment: no login in the sandbox.
	"authenticate": true, "logout": true, "auth/status": true, "auth/status_update": true, "_auth/status_update": true,
	// Through these the agent would read, write and run on the host.
	"fs/read_text_file": true, "fs/write_text_file": true,
	"terminal/create": true, "terminal/output": true, "terminal/wait_for_exit": true, "terminal/kill": true, "terminal/release": true,
	// The model's address is the proxy's to set.
	"providers/list": true, "providers/set": true, "providers/disable": true,
	// The editor's MCP servers are closed, and so is the way to them.
	"mcp/message": true,
	// It ends a URL elicitation, and none begins.
	"elicitation/complete": true,
	// Not used yet, so not looked at.
	"session/fork": true, "session/status": true, "session/options": true, "session/set_title": true,
	"session/archive": true, "session/unarchive": true, "proxy/initialize": true, "proxy/successor": true,
}
