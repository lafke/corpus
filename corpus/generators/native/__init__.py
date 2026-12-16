from corpus.generators.native import ecma

PROFILES = {profile.language: profile for profile in (ecma.profile(True), ecma.profile(False))}
