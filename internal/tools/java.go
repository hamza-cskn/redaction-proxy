package tools

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A version of Java is one number. JDK 8 calls itself 1.8 as well.
var (
	pomRE = regexp.MustCompile(`<(?:java\.version|javaVersion|java\.release|jdk\.version|maven\.compiler\.\w+|release|source|target)>\s*(?:1\.)?(\d{1,2})(?:\.\d+)*\s*</`)
	// Gradle's builds are programs: these are the ways to name a version
	// that a program needn't run for.
	gradleRE = regexp.MustCompile(`(?:JavaLanguageVersion\.of|jvmToolchain|JavaVersion\.toVersion)\(\s*["']?(?:1\.)?(\d{1,2})\b|` +
		`\b(?:VERSION|JVM)_(?:1_)?(\d{1,2})\b|` +
		`(?:(?:source|target)Compatibility|options\.release|jvmTarget)\s*(?:=|\.set\(|\s)\s*["']?(?:1\.)?(\d{1,2})\b`)
	gradlePropsRE = regexp.MustCompile(`(?mi)^\s*(?:toolchainVersion|(?:java|jdk|jvm)[\w.-]*)\s*=\s*["']?(?:1\.)?(\d{1,2})["']?\s*$`)
	gradleOfRE    = regexp.MustCompile(`gradle-(\d+)\.(\d+)`)
	javaImageRE   = regexp.MustCompile(`^(?:eclipse-temurin|openjdk|amazoncorretto|java|zulu-openjdk\w*):(?:\d+-)?(\d+)|^(?:maven|gradle):.*?(?:jdk|temurin|corretto|openjdk)-?(\d+)`)

	bootParentRE = regexp.MustCompile(`<artifactId>spring-boot-starter-parent</artifactId>\s*<version>(\d+)\.`)
	bootPluginRE = regexp.MustCompile(`org\.springframework\.boot["')\s]+version\s*[("']+(\d+)\.`)
)

const javaDefault = 21

// javaBuild is one build of Maven or Gradle: a directory with all below it.
type javaBuild struct {
	named         []int
	least, most   int // the versions its tools run on
	boot          int // Spring Boot's
	maven, gradle bool
	mvnw, gradlew bool
}

// java is the JDK that the build files name. The build's own tool limits it
// from both sides: Gradle 7.4 knows Java up to 17, Spring Boot 3 begins there.
func java(p *project) *Need {
	pins := append(append(p.pinned("java"), p.versionFiles(".java-version")...), p.sdkman()...)
	builds := p.javaBuilds()
	if len(builds) == 0 && len(pins) == 0 && !p.codeAlone(".java") {
		return nil
	}
	want, maven, gradle := 0, false, false
	for _, b := range builds {
		want = max(want, b.version(p, pins))
		maven = maven || b.maven && !b.mvnw
		gradle = gradle || b.gradle && !b.gradlew && !b.maven
	}
	if want == 0 {
		want = javaDefault
		if len(pins) > 0 {
			want = pins[0].java()
		}
	}
	n := &Need{MB: 220, of: "java"}
	for _, v := range slices.Compact([]int{hasJDK(want, 99), javaDefault}) {
		is := strconv.Itoa(v)
		name, image, on := "Java "+is, "eclipse-temurin:"+is+"-jdk", "/opt/java/openjdk/bin"
		lines := []string{}
		if maven {
			image = "maven:3-eclipse-temurin-" + is
			lines = append(lines, "COPY --from="+image+" /usr/share/maven /usr/share/maven")
			name, on = name+" with Maven", on+":/usr/share/maven/bin"
		}
		if gradle {
			from := "gradle:8-jdk21"
			if v >= 25 {
				from = "gradle:9-jdk25" // the first one that runs on it
			}
			lines = append(lines, "COPY --from="+from+" /opt/gradle /opt/gradle")
			name, on = name+" with Gradle", on+":/opt/gradle/bin"
		}
		n.try(name, append(append([]string{"COPY --from=" + image + " /opt/java/openjdk /opt/java/openjdk"}, lines...),
			// Before 18 a JDK reads and writes text as the system's language has it.
			"ENV JAVA_HOME=/opt/java/openjdk LANG=C.UTF-8 PATH="+on+":$PATH",
			// Java draws text (a chart, a captcha, a PDF) with the system's fonts.
			"RUN "+apt("fontconfig")+" && java -version")...)
	}
	return n
}

// javaBuilds are the builds of the project.
func (p *project) javaBuilds() []*javaBuild {
	files := p.all("pom.xml", "build.gradle", "build.gradle.kts", "gradle.properties", "libs.versions.toml",
		"gradle-wrapper.properties", "gradle-daemon-jvm.properties", "maven-wrapper.properties", "mvnw", "gradlew")
	at := map[string]*javaBuild{}
	var all []*javaBuild
	for _, f := range files {
		if f.kind == "pom.xml" || strings.HasPrefix(f.kind, "build.gradle") {
			if p.buildOf(at, f.dir) == nil {
				b := &javaBuild{most: 99}
				at[f.dir] = b
				all = append(all, b)
			}
		}
	}
	for _, f := range files {
		if b := p.buildOf(at, f.dir); b != nil {
			b.read(f)
		}
	}
	return all
}

// buildOf is the build that a directory belongs to.
func (p *project) buildOf(at map[string]*javaBuild, dir string) *javaBuild {
	for {
		if b := at[dir]; b != nil || dir == "." {
			return b
		}
		dir = path.Dir(dir)
	}
}

func (b *javaBuild) read(f file) {
	name := func(re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(f.text, -1) {
			n, _ := strconv.Atoi(strings.Join(m[1:], ""))
			b.named = append(b.named, max(n, 8))
		}
	}
	number := func(re *regexp.Regexp) {
		if m := re.FindStringSubmatch(f.text); m != nil {
			n, _ := strconv.Atoi(m[1])
			b.boot = max(b.boot, n)
		}
	}
	switch f.kind {
	case "pom.xml":
		b.maven = true
		name(pomRE)
		number(bootParentRE)
	case "build.gradle", "build.gradle.kts":
		b.gradle = true
		name(gradleRE)
		number(bootPluginRE)
	case "gradle.properties", "libs.versions.toml", "gradle-daemon-jvm.properties":
		name(gradlePropsRE)
	case "gradle-wrapper.properties":
		if m := gradleOfRE.FindStringSubmatch(f.text); m != nil {
			major, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			b.most = gradleRuns(ver(major, minor))
			if major >= 9 {
				b.least = 17
			}
		}
	case "mvnw":
		b.mvnw = true
	case "gradlew":
		b.gradlew = true
	}
}

// gradleRuns is the newest Java that a version of Gradle runs on
// (docs.gradle.org, compatibility matrix).
func gradleRuns(gradle version) int {
	most := 11
	for _, g := range []struct {
		from version
		java int
	}{{ver(5, 4), 12}, {ver(6, 0), 13}, {ver(6, 3), 14}, {ver(6, 7), 15}, {ver(7, 0), 16}, {ver(7, 3), 17}, {ver(7, 5), 18}, {ver(7, 6), 19},
		{ver(8, 3), 20}, {ver(8, 5), 21}, {ver(8, 8), 22}, {ver(8, 10), 23}, {ver(8, 14), 24}, {ver(9, 1), 25}, {ver(9, 4), 99}} {
		if gradle.compare(g.from) >= 0 {
			most = g.java
		}
	}
	return most
}

// version is the JDK for a build: the pinned one, the highest that its files
// name, the project's Dockerfile's, or what Spring Boot takes for itself.
func (b *javaBuild) version(p *project, pins []pin) int {
	least := b.least
	if b.boot >= 3 {
		least = max(least, 17)
	}
	fits := func(vs []int) int {
		top := 0
		for _, v := range vs {
			if v <= b.most {
				top = max(top, v)
			}
		}
		return top
	}
	for _, pin := range pins {
		if v := pin.java(); v >= least && v <= b.most {
			return hasJDK(v, b.most)
		}
	}
	want := fits(b.named)
	if want == 0 {
		want = fits(javas(p.inBase(javaImageRE)))
	}
	if want == 0 {
		want = min(javaDefault, b.most)
		if b.maven && b.boot > 0 { // its parent's own setting
			want = 17
			if b.boot < 3 {
				want = 8
			}
		}
	}
	return hasJDK(max(want, least), b.most)
}

// java is a pin's version as Java's one number: 1.8 is 8.
func (p pin) java() int {
	if p.v.part[0] == 1 && p.v.named > 1 {
		return max(p.v.part[1], 8)
	}
	return p.v.part[0]
}

func javas(pins []pin) (vs []int) {
	for _, p := range pins {
		vs = append(vs, p.java())
	}
	return vs
}

// hasJDK is the nearest version that there is an image of: one that has long
// term support, for those nobody makes any more. It is most at most.
func hasJDK(v, most int) int {
	switch {
	case v == 8 || v == 11 || v >= 16:
		return v
	case v < 11 && most >= 11:
		return 11
	case v > 11 && most >= 17:
		return 17
	case v > 11:
		return 11
	}
	return 8
}

var sdkmanRE = regexp.MustCompile(`(?m)^\s*(?:java|java\.runtime\.version)\s*=\s*(\S+)`)

// sdkman are the versions in .sdkmanrc, and in Heroku's system.properties.
func (p *project) sdkman() []pin {
	var pins []pin
	for _, f := range p.all(".sdkmanrc", "system.properties") {
		if m := sdkmanRE.FindStringSubmatch(f.text); m != nil {
			pins = appendPin(pins, m[1], f.depth)
		}
	}
	return byDepth(pins)
}
