# Java Security Log Analyser

A Java 17 command-line application that analyses Linux SSH logs, detects suspicious login patterns and generates alerts and PDF reports.

## Installation and Usage

1. Download the executable JAR from [GitHub Releases](https://github.com/rayhang07/Digital-Artefact-Main/releases) and install Java 17.
2. Open a terminal and navigate to the directory containing the JAR.
3. Launch using `java -jar java-security-log-analyser-1.0.0.jar`.
4. Download sample logs from [Sample Logs](./sample%20logs/) and provide its full path when using the `loganalyser--analyse` command.
5. Use `loganalyser--config` to change detection thresholds, `loganalyser--alerts` to review alerts and `loganalyser--report` to generate a PDF.

See [USER_GUIDE](./docs/USER_GUIDE.md) for further guidance.