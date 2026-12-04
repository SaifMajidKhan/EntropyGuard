
# EntropyGuard

### Ransomware Detection Using Shannon Entropy

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red)
![Tests](https://img.shields.io/badge/Tests-79%20Passed-brightgreen)
![Version](https://img.shields.io/badge/Version-1.0-emerald)
![Status](https://img.shields.io/badge/Status-Educational%20Prototype-orange)

EntropyGuard is an educational cybersecurity prototype that
detects suspicious file modifications through block-wise
Shannon entropy analysis and baseline comparison.

Developed as an Information Security semester project at
Riphah International University, Islamabad.

## Problem Statement

Ransomware encrypts files, making their contents inaccessible
to legitimate users. Encryption often increases the statistical
entropy of file contents.

However, legitimate compressed archives, images and encrypted
documents may also exhibit high entropy.

EntropyGuard investigates whether comparing previous and current
file entropy profiles can reduce false alarms compared with
absolute entropy threshold detection.

## Core Features

- Custom Shannon entropy implementation.
- Configurable block-wise file analysis.
- In-memory baseline entropy profiles.
- Baseline-aware entropy change detection.
- Normal, suspicious and high-risk classifications.
- Automatic folder monitoring.
- Persistent CSV security event logging.
- Interactive Streamlit security dashboard.
- File entropy visualization and byte distribution analysis.
- Controlled AES encryption experiments.
- Detection accuracy and false-positive evaluation.
- Execution time and memory benchmarking.
- Configurable threshold evaluation.
- 79 automated tests.

## Detection Methodology

1. Read a file in configurable blocks.
2. Calculate byte frequencies and probabilities.
3. Calculate Shannon entropy for each block.
4. Capture the original entropy profile as a baseline.
5. Monitor the designated folder for file modifications.
6. Compare previous and current block entropy values.
7. Classify suspicious entropy increases.
8. Record security events and display alerts.

Shannon entropy ranges from 0 to 8 bits per byte.

High entropy alone does not establish that a file has been
encrypted or that ransomware is present.

## Default Configuration

| Parameter | Value |
|---|---:|
| Block size | 4096 bytes |
| High entropy threshold | 7.5 bits/byte |
| Entropy increase threshold | 1.5 bits/byte |
| Monitoring interval | 1 second |

The selected configuration represents an exploratory balance
between detection sensitivity and computational overhead.

## Technology Stack

- Python 3.11
- Streamlit
- Plotly
- Pandas
- Cryptography
- Pytest
- CSV event storage

The core Shannon entropy algorithm is implemented manually
without relying on an external entropy calculation library.

## Installation

Clone the repository:

```powershell
git clone https://github.com/SaifMajidKhan/EntropyGuard.git
cd EntropyGuard
```

Create and activate a Python virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

During development, the implementation is available on the
`feat/entropy-core` branch. The finalized implementation will
be merged into `main`.

## Running the Application

Generate the controlled sample dataset:

```powershell
python -m demo.generate_samples
```

Generate experimental results:

```powershell
python -m demo.evaluate_samples
python -m demo.evaluate_detection
python -m demo.benchmark
python -m demo.tune_thresholds
```

Launch the dashboard:

```powershell
python -m streamlit run app.py
```

Open:

http://127.0.0.1:8501

To start the folder monitor, open a separate terminal,
activate the virtual environment and run:

```powershell
python -m demo.monitor_demo
```

The monitoring process runs separately from the dashboard.

## Dashboard Pages

| Page | Purpose |
|---|---|
| Overview | Security metrics and entropy comparison |
| Live Events | Security alerts, event filtering and CSV export |
| File Analyzer | Individual file and block entropy analysis |
| Evaluation | Accuracy, performance and configuration experiments |
| About | Project scope, features and limitations |

## Safe Detection Demonstration

```powershell
python -m demo.detection_demo
```

The demonstration creates harmless synthetic data and
illustrates how localized entropy increases can be detected
even when the average file entropy remains relatively low.

No real ransomware is used.

## Automated Testing

Run the complete test suite:

```powershell
python -m pytest -v
```

Expected result at the documented development milestone:

```text
79 passed
```

Tests cover entropy calculations, file analysis, baseline
management, detection logic, event logging and folder monitoring.

## Experimental Results

The detection methods were compared using nine controlled
scenarios containing six benign and three encryption cases.

| Metric | Absolute Entropy | EntropyGuard |
|---|---:|---:|
| Accuracy | 55.56% | 77.78% |
| Precision | 42.86% | 66.67% |
| Recall | 100.00% | 66.67% |
| False positive rate | 66.67% | 16.67% |
| True positives | 3 | 2 |
| True negatives | 2 | 5 |
| False positives | 4 | 1 |
| False negatives | 0 | 1 |

Baseline-aware detection reduced the false-positive rate
by 75% relative to absolute entropy detection, while missing
one encryption scenario.

These results describe a small controlled experiment and
do not establish real-world ransomware detection accuracy.

### Performance Benchmark

Measured using the development laptop with 4096-byte blocks.

| File size | Median analysis time | Peak traced Python memory |
|---|---:|---:|
| 1 MiB | 84.392 ms | 92.020 KiB |
| 5 MiB | 349.448 ms | 400.863 KiB |
| 10 MiB | 697.914 ms | 784.895 KiB |

Actual performance depends on hardware, file contents and
system workload.

## Project Structure

```text
EntropyGuard/
├── .streamlit/
├── assets/
├── demo/
├── docs/
├── logs/
├── src/
│   ├── entropy.py
│   ├── file_analyzer.py
│   ├── baseline.py
│   ├── detector.py
│   ├── event_logger.py
│   └── monitor.py
├── tests/
├── app.py
├── requirements.txt
└── README.md
```

## Limitations

- High entropy does not prove ransomware activity.
- Legitimate compression can produce false positives.
- Encryption of already high-entropy files may be missed.
- Small or non-comparable blocks may be skipped.
- Polling may miss short-lived file modifications.
- Baseline profiles are stored in memory.
- The detector does not automatically prevent attacks.
- The experimental dataset is small and synthetic.

## Ethical and Safety Considerations

EntropyGuard is intended exclusively for educational research
and authorized security experimentation.

All experiments use harmless synthetic data or files created
specifically for testing. AES encryption is used only to
produce controlled experimental samples.

The monitoring engine does not modify protected files.

No real ransomware is executed, distributed or included.

## Academic Context

- University: Riphah International University
- Campus: Islamabad I-14
- Program: BS Computer Science
- Course: Information Security
- Semester: 7th
- Project: Ransomware Detection Using Entropy

## AI Assistance

ChatGPT was used to assist with implementation guidance,
debugging, testing, documentation and conceptual explanations.

Experimental results were obtained by executing the project
on the development laptop.

## Disclaimer

EntropyGuard is an educational proof of concept, not a
replacement for professional endpoint protection, antivirus
software, secure backups or incident response systems.