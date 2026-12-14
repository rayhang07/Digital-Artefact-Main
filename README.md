# Java Security Log Analyser

A Java 17 command-line application that analyses Linux SSH logs, detects suspicious login patterns and generates alerts and PDF reports.

## Installation and Usage

1. Download the executable JAR from [GitHub Releases](https://github.com/rayhang07/Digital-Artefact-Main/releases) and install Java 17.
2. Open a terminal and navigate to the directory containing the JAR.
3. Launch using `java -jar java-security-log-analyser-1.0.0.jar`.
4. Download sample logs from [Sample Logs](./sample%20logs/) and provide its full path when using the `loganalyser--analyse` command.
![analyse](./screenshots/analyse.png)
5. Use `loganalyser--config` to change detection thresholds
![config](./screenshots/config.png)
6. Use `loganalyser--alerts` to review alerts
![alert](./screenshots/alerts.png) 
7. Use`loganalyser--report` to generate a PDF.
![report](./screenshots/report.png)

See [USER_GUIDE](./docs/USER_GUIDE.md) for further guidance.