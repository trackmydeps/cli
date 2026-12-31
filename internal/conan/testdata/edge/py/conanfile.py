from conan import ConanFile


class App(ConanFile):
    settings = "os", "arch", "compiler", "build_type"
    requires = ("zlib/1.3.1", "openssl/3.0.13")
    tool_requires = [
        "cmake/3.27.7",
        # "ninja/1.11.1",
        "meson/1.2.3",
    ]
    _sqlite = "3.45.0"

    def requirements(self):
        self.requires("libcurl/8.3.0", transitive_headers=True)
        self.requires(f"sqlite3/{self._sqlite}")
        self.requires(self._boost)
        self.requires("libpng/[>=1.6 <2]")
        # self.requires("libjpeg/9e")
        if self.options.with_fmt:
            self.requires('fmt/10.2.1')
        if self.settings.os == "Windows":
            self.requires(
                "wolfssl/5.6.4"
            )

    def build_requirements(self):
        self.test_requires("gtest/1.14.0")
        self.tool_requires("pkgconf/" + self._pkgconf)

    def validate(self):
        if requires == "zlib/0":
            pass
