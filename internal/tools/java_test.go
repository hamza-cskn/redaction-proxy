package tools

import "testing"

func TestJava(t *testing.T) {
	const boot4 = "<parent><artifactId>spring-boot-starter-parent</artifactId>\n    <version>4.2.0</version></parent>"
	wrapper := func(v string) string {
		return "distributionUrl=https\\://services.gradle.org/distributions/gradle-" + v + "-bin.zip\n"
	}
	check(t, []found{
		// 1.8 is 8, and without a wrapper Maven comes along.
		{"elunez/eladmin", tree{"eladmin/pom.xml": "<parent><artifactId>spring-boot-starter-parent</artifactId>\n<version>2.7.18</version></parent>\n<java.version>1.8</java.version>"},
			"maven:3-eclipse-temurin-8 | maven:3-eclipse-temurin-21"},
		{"spring-projects/spring-petclinic", tree{"pom.xml": boot4 + "<java.version>17</java.version>", "mvnw": "#!/bin/sh\n", "build.gradle": "", "gradlew": ""},
			"eclipse-temurin:17-jdk | eclipse-temurin:21-jdk"},
		// It leaves the version to Spring Boot, whose own is 17.
		{"spring-petclinic/spring-petclinic-rest", tree{"pom.xml": boot4, "mvnw": ""}, "eclipse-temurin:17-jdk | eclipse-temurin:21-jdk"},
		{"melloware/quarkus-monorepo", tree{"pom.xml": "<maven.compiler.release>21</maven.compiler.release>", "mvnw": ""}, "eclipse-temurin:21-jdk"},
		// Its tests are for five versions of Java, but Gradle 6 runs on none after 15.
		{"auth0/java-jwt", tree{"lib/build.gradle": "languageVersion = JavaLanguageVersion.of(11)\nlanguageVersion = JavaLanguageVersion.of(8)\nlanguageVersion = JavaLanguageVersion.of(17)\nlanguageVersion = JavaLanguageVersion.of(21)\n",
			"build.gradle": "", "gradlew": "", "gradle/wrapper/gradle-wrapper.properties": wrapper("6.9.2")}, "eclipse-temurin:11-jdk | eclipse-temurin:21-jdk"},
		{"gothinkster/spring-boot-realworld-example-app", tree{"build.gradle": "plugins { id 'org.springframework.boot' version '2.6.3' }\nsourceCompatibility = '11'\n",
			"gradlew": "", "gradle/wrapper/gradle-wrapper.properties": wrapper("7.4")}, "eclipse-temurin:11-jdk | eclipse-temurin:21-jdk"},
		{"nomisRev/ktor-arrow-example", tree{"build.gradle.kts": "kotlin {\n  jvmToolchain(21)\n}\n", "gradlew": ""}, "eclipse-temurin:21-jdk"},
		// The build names 17, Gradle 9 needs no more.
		{"gotson/komga", tree{"build.gradle.kts": "", "komga/build.gradle.kts": "java {\n    sourceCompatibility = \"17\"\n}\n", "gradlew": "",
			"gradle/wrapper/gradle-wrapper.properties": wrapper("9.4.0")}, "eclipse-temurin:17-jdk | eclipse-temurin:21-jdk"},
		{"stripe-samples/accept-a-payment", tree{"mise.toml": "[tools]\njava = \"temurin-17\"\n", "server/java/pom.xml": "<maven.compiler.source>1.8</maven.compiler.source>"},
			"maven:3-eclipse-temurin-17 | maven:3-eclipse-temurin-21"},
		{"Gradle without a wrapper", tree{"build.gradle": ""}, "eclipse-temurin:21-jdk gradle:8-jdk21"},
		{"a version nobody makes", tree{"pom.xml": "<java.version>13</java.version>"}, "maven:3-eclipse-temurin-17 | maven:3-eclipse-temurin-21"},
		{"a file of Java", tree{"Main.java": "class Main {}"}, "eclipse-temurin:21-jdk"},
	})
}

func TestGradleRuns(t *testing.T) {
	for v, want := range map[version]int{ver(5, 0): 11, ver(6, 9): 15, ver(7, 4): 17, ver(8, 5): 21, ver(8, 14): 24, ver(9, 1): 25, ver(10, 0): 99} {
		if got := gradleRuns(v); got != want {
			t.Errorf("Gradle %s: %d, want %d", v, got, want)
		}
	}
}
