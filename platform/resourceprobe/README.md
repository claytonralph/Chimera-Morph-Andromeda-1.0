# Process resource probes

Linux counts current process file descriptors, excluding its own temporary directory handle. Windows uses GetProcessHandleCount for the current process only; no extra rights, process identity or handle names are requested. Other platforms return ErrUnsupported. Windows cross-build is not native execution. Counts are approximate and are not comparable to socket counts or whole-service measurements.
