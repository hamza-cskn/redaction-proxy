package detect

import (
	"strings"
	"testing"
	"time"

	"redactproxy/internal/testkit"
)

// Code in a page or a template is read as code: a name in it that ends in
// Local is no host, and what an attribute takes for an expression no
// password. The lines are of real projects, whose pages stopped to work or to
// build.
func TestCodeInAPage(t *testing.T) {
	for _, tc := range []struct{ project, file, text string }{
		{"neozhu/CleanArchitectureWithBlazorServer", "UserActionInfo.razor", "@using CleanArchitecture.Blazor.Internal\n\n<MudText>@_date</MudText>\n\n@code {\n    [Parameter] public string? Name { get; set; }\n    private TimeZoneInfo _resolvedTimeZone = TimeZoneInfo.Local;\n}\n"},
		{"neozhu/CleanArchitectureWithBlazorServer", "Register.razor", "@code {\n\tprivate sealed class InputModel\n\t{\n\t\tpublic string? TimeZoneId { get; set; } = TimeZoneInfo.Local.Id;\n\t\tpublic TimeZoneInfo Zone => TimeZoneInfo.Local;\n\t}\n}\n"},
		{"dotnet/eShop", "_ScopeListItem.cshtml", "<input id=\"scopes_@Model.Value\"\n       name=\"@Model.CheckboxName\">\n<label for=\"scopes_@Model.Value\">@Model.Description</label>\n"},
		{"dotnet/eShop", "Chatbot.razor", "<p @key=\"@message\" class=\"message message-@message.Role\">@MessageProcessor.AllowImages(message.Text)</p>\n"},
		{"", "a.cshtml", "@{\n    var zone = TimeZoneInfo.Local;\n}\n@if (zone == TimeZoneInfo.Local)\n{\n    <b>@Html.DisplayFor(m => m.Local)</b>\n}\n<a @onclick=\"() => Show(TimeZoneInfo.Local)\">@(TimeZoneInfo.Local)</a>\n"},
		{"composer/packagist", "show.html.twig", "{% if message.internal %}\n  <span>{{ message.internal ? 'Internal' : 'Public' }}</span>\n{% endif %}\n"},
		{"outreachy", "a.html", "<script>\n  for (const i of items) { if (i.local) { show(i.local); } }\n</script>\n"},
		{"mastodon/mastodon", "new_report.text.erb", "<%= raw(@report.local? ? t('admin_mailer.new_report.body', target: @report.target_account.pretty_acct) : t('admin_mailer.new_report.body_remote', domain: @report.account.domain)) %>\n"},
		{"", "a.html.erb", "<% if report.local? %>\n  <p><%= account.local %></p>\n<% end %>\n"},
		{"", "a.html.heex", "<%= if @conn.local do %>\n  <b><%= user.local %></b>\n<% end %>\n"},
		{"", "a.ejs", "<% if (user.local) { %>\n  <b><%= user.local %></b>\n<% } %>\n"},
		{"", "a.jsp", "<% if (user.local) { %>\n  <b><%= user.internal %></b>\n<% } %>\n"},
		{"", "a.blade.php", "@php\n$zone = $clock.local;\n@endphp\n<b>{{ config.local }} {!! $user.local !!}</b>\n<input wire:model=\"password\" :password=\"password\">\n"},
		{"n8n-io/n8n", "AgentChannelStandardEditView.vue", "<template>\n\t<CredentialSelect\n\t\t:credentials=\"credentials\"\n\t\t:force-new-credential=\"forceNewCredential && !connected\"\n\t\t@select-credential=\"(id) => select(id)\"\n\t/>\n\t<b v-if=\"config.local\">{{ config.local }}</b>\n</template>\n<script setup lang=\"ts\">\nconst zone = clock.local;\n</script>\n"},
		{"", "login.component.html", "<app-login [password]=\"password\" (password)=\"password = value\" *ngIf=\"user.local\"></app-login>\n"},
	} {
		if got := redactNamed(t, tc.file, tc.text); got != tc.text {
			t.Errorf("%s: %s\n%s\nbecame\n%s", tc.project, tc.file, tc.text, got)
		}
	}
}

// What a page says, and a string in its code, is text: a secret in it is
// hidden as it is in any other.
func TestSecretInAPage(t *testing.T) {
	pw, host := testkit.Entropy(20, 71), "db1043.corp.internal"
	at := []struct{ file, text string }{
		{"a.razor", "<p>password: %s</p>\n@code {\n    int a = 1;\n}\n"},
		{"a.razor", "@code {\n    string password = \"%s\";\n}\n"},
		{"a.razor", "@code {\n    string Password = \"%s\";\n\n<p>not closed\n"},
		{"a.razor", "@{\n    var a = 1;\n    <p>password: %s</p>\n}\n"},
		{"a.razor", "@if (user.Local)\n{\n    <p>password: %s</p>\n}\n"},
		{"a.razor", "@* password: %s *@\n"},
		{"a.razor", "<Login Password=\"%s\" Zone=\"@TimeZoneInfo.Local\" />\n"},
		{"a.cshtml", "@Html.Password(\"a\", new { password = \"%s\" })\n"},
		{"a.html", "<p>password: %s</p>\n<script>var a = i.local;</script>\n<p>password: %s</p>\n"},
		{"a.html", "<script>var password = '%s';</script>\n"},
		{"a.html", "<script type=\"text/template\"><p>password: %s</p></script>\n"},
		{"a.html", "<script>\n// password: %s\n</script>\n"},
		{"a.html", "<input type=\"password\" name=\"password\" value=\"%s\">\n"},
		{"a.html.erb", "<%% login(password: \"%s\") %%>\n"},
		{"a.html.erb", "<p>password: %s</p>\n<%% if a.local %%>\n<p>password: %s</p>\n<%% end %%>\n"},
		{"a.twig", "{%% set password = \"%s\" %%}\n"},
		{"a.twig", "{# password: %s #}\n"},
		{"a.yml.j2", "password: %s\nzone: {{ zone.local }}\n"},
		{"a.blade.php", "<p>password: %s</p>\n@php\n$password = '%s';\n@endphp\n"},
		{"a.vue", "<template>\n  <Login password=\"%s\" :password=\"'%s'\" :zone=\"clock.local\" />\n  <p>password: %s</p>\n</template>\n<script>\nconst password = \"%s\";\n</script>\n<p>password: %s</p>\n"},
		{"a.vue", "<template>\n  <Login :options=\"{ password: '%s' }\" />\n</template>\n"},
		{"a.component.html", "<app-login [options]=\"{password: '%s'}\" password=\"%s\"></app-login>\n"},
	}
	for _, tc := range at {
		text := strings.ReplaceAll(strings.ReplaceAll(tc.text, "%s", pw), "%%", "%")
		if got := redactNamed(t, tc.file, text); strings.Contains(got, pw) {
			t.Errorf("%s\n%s\nbecame\n%s", tc.file, text, got)
		}
		text = strings.ReplaceAll(strings.ReplaceAll(tc.text, "%s", "http://"+host+"/a"), "%%", "%")
		if got := redactNamed(t, tc.file, text); strings.Contains(got, host) {
			t.Errorf("%s\n%s\nbecame\n%s", tc.file, text, got)
		}
	}
}

// An address in a page is one, whatever Razor makes of the "@".
func TestAddressInAPage(t *testing.T) {
	for file, text := range map[string]string{
		"a.razor": "<p>jane.doe@acme-tools.io</p>\n", "a.cshtml": "@{ var a = \"jane.doe@acme-tools.io\"; }\n", "b.cshtml": "<a href=\"mailto:jane.doe@acme-tools.io\">@Model.Name</a>\n",
		"a.html": "<script>var a = 'jane.doe@acme-tools.io';</script>\n", "b.html": "<p>{{ name }} jane.doe@acme-tools.io</p>\n", "a.vue": "<template><p>jane.doe@acme-tools.io</p></template>\n",
	} {
		if got := redactNamed(t, file, text); strings.Contains(got, "jane.doe") {
			t.Errorf("%s\n%s\nbecame\n%s", file, text, got)
		}
	}
}

// Code that is opened again and again and never closed is not read to the end of
// the text each time.
func TestCodeOpenedInVain(t *testing.T) {
	for file, piece := range map[string]string{"a.razor": "@{ ", "b.razor": "@( ", "a.html": "<script>", "b.html": "{{ ", "c.html": " :a=\"", "a.erb": "<% ' ", "a.twig": "{% \" "} {
		text := strings.Repeat(piece, 1<<20/len(piece))
		start := time.Now()
		if src := readSource(file, text); src == nil {
			t.Errorf("%s isn't read", file)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s with %q took %v", file, piece, d)
		}
	}
}
