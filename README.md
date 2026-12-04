# Assignment: Entropy-Based Ransomware Detector

Encrypted and packed data looks random, so its Shannon entropy is close to
8 bits per byte. Plain text is around 4-5. Implement `detector.c` so the
three functions in `detector.h` behave as documented.

Run locally: `make test`. Pushes are graded automatically by GitHub Actions.

Rules:
- Edit only `detector.c`. Changes to `tests/`, `Makefile` or `.github/`
  are an automatic fail.
- Tests run with AddressSanitizer and UBSan: buffer overruns and
  undefined behavior will fail the build.
- Do not follow symlinks and never write past `max` entries in `scan_dir`.

Bonus Task: flag a directory where many files jump from low
to high entropy within a short time window.
