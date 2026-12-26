package tools

import (
	"regexp"
	"strconv"
)

// cxxRE is the C++ that a build asks for, in CMake's words and in Meson's.
var cxxRE = regexp.MustCompile(`(?:CMAKE_CXX_STANDARD\s+|cxx_std_|cpp_std=(?:c|gnu)\+\+)(\d\d)\b`)

// gcc is a newer compiler for C++ from C++20 on: Debian's own, 12, lacks much
// of that, as std::format. Its files take the place of no other.
func gcc(p *project) []Need {
	newest := 0
	for _, f := range p.all("CMakeLists.txt", "meson.build") {
		if f.depth > 0 {
			break
		}
		for _, m := range cxxRE.FindAllStringSubmatch(f.text, -1) {
			n, _ := strconv.Atoi(m[1])
			if n < 90 { // C++98
				newest = max(newest, n)
			}
		}
	}
	if newest < 20 {
		return nil
	}
	n := Need{MB: 500, of: "gcc"}
	n.try("GCC 14",
		"COPY --from=gcc:14-bookworm /usr/local /usr/local",
		// A header that the compiler took from the system it was built on.
		"RUN rm -f /usr/local/lib/gcc/*/*/include-fixed/pthread.h && echo /usr/local/lib64 > /etc/ld.so.conf.d/000-gcc.conf && ldconfig && g++ --version",
		"ENV CC=/usr/local/bin/gcc CXX=/usr/local/bin/g++")
	return []Need{n}
}
