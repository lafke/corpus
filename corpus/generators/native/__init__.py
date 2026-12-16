from corpus.generators.native import ecma, go

PROFILES = {
    profile.language: profile for profile in (ecma.profile(True), ecma.profile(False), go.PROFILE)
}
