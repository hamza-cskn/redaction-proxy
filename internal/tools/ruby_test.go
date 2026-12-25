package tools

import "testing"

func TestRuby(t *testing.T) {
	const slim = "-slim-bookworm"
	check(t, []found{
		{"TheOdinProject/theodinproject", tree{".ruby-version": "3.4.13\n", "Gemfile": "ruby File.read('.ruby-version').strip\n", "Gemfile.lock": "RUBY VERSION\n   ruby 3.4.13p195\n"},
			"ruby:3.4.13" + slim + " | ruby:3.4" + slim},
		{"openstreetmap/openstreetmap-website", tree{"Gemfile": "source \"https://rubygems.org\"\n", "Dockerfile": "FROM ruby:3.3-slim\n"}, "ruby:3.3" + slim},
		{"rubygems/gemstash", tree{"gemstash.gemspec": "  spec.required_ruby_version = \">= 3.3\"\n"}, "ruby:3.4" + slim},
		{"jeremyevans/roda-sequel-stack", tree{"Gemfile": "gem 'roda', '>= 3.111'\n"}, "ruby:3.4" + slim},
		{"the Gemfile's", tree{"Gemfile": "ruby \"~> 3.3.0\"\n"}, "ruby:3.3" + slim},
		{"the Gemfile's exact one", tree{"Gemfile": "ruby '3.2.2'\n"}, "ruby:3.2.2" + slim + " | ruby:3.2" + slim},
		// Images for this Debian begin with 3.1.
		{"an old one", tree{".ruby-version": "2.7.8"}, "ruby:2.7.8" + slim + " | ruby:2.7" + slim + " | ruby:3.1" + slim},
		{"JRuby", tree{".ruby-version": "jruby-9.4.8.0", "Gemfile": ""}, "ruby:3.4" + slim},
	})
}
