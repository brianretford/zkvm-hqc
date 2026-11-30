# Benchmark the standard payload sizes from 1 KiB to 10 MiB.
bench: (bench-size "1") (bench-size "10") (bench-size "100") (bench-size "1024") (bench-size "10240")

# Benchmark one payload size in KiB.
bench-size kib:
    RISC0_DEV_MODE=0 cargo run --release --example bench -- {{quote(kib)}}
