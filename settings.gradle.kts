pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
        // Local offline cache on the owner's build machine only;
        // absent on CI runners, where public repos above are used.
        val local = file("/home/hatch/workspace/tools/local-maven")
        if (local.exists()) maven { url = uri(local) }
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        val local = file("/home/hatch/workspace/tools/local-maven")
        if (local.exists()) maven { url = uri(local) }
    }
}

rootProject.name = "ZedSecure"
include(":app")
include(":shared")
include(":desktop")
