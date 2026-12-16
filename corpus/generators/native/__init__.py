from corpus.generators.native import ecma, go, php

PROFILES = {
    profile.language: profile
    for profile in (ecma.profile(True), ecma.profile(False), go.PROFILE, php.PROFILE)
}
