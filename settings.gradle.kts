pluginManagement {
    repositories {
        maven { url = uri("file:///home/hatch/workspace/tools/local-maven") }
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("file:///home/hatch/workspace/tools/local-maven") }
    }
}

rootProject.name = "ZedSecure"
include(":app")
include(":shared")
include(":desktop")
