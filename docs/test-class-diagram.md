Test classes
The test classes are shown separately so the application architecture remains clear. These are test dependencies, not production components.
```mermaid
classDiagram
direction TB

class CommandAlertsTest {
  -CommandAlerts commandAlerts
  -Alert alert
  -Alert secondAlert
  -Alert duplicateAlert
  -ByteArrayOutputStream outputStream
  -PrintStream originalOut
  +setUp() void
  +tearDown() void
  +addNewAlert() void
  +addDuplicateAlert() void
  +displayAlerts() void  gjfc bb                   jk
  +displayEmptyAlerts() void
  +handleAlerts() void
  +handleEmptyAlerts() void
}

class CommandAnalysisTest {
  -ByteArrayOutputStream outputStream
  -CommandAnalysis commandAnalysis
  -Scanner scanner
  -CommandAlerts commandAlerts
  -PrintStream originalOut
  -CommandConfig commandConfig
  -CommandSummary commandSummary
  +setUp() void
  +tearDown() void
  +testHandleAnalysisWithMismatchedQuotes() void
  +testHandleAnalysisWithValidPath() void
  +testHandleAnalysisWithQuotes() void
  +testHandleAnalysisWithNonRegularFile() void
  +testHandleAnalysisWithNonExistentFile() void
  +testHandleAnalysisWithUnreadableFile() void
}

class CommandConfigTest {
  -CommandConfig commandConfig
  -ByteArrayOutputStream outputStream
  -PrintStream originalOut
  +setUp() void
  +tearDown() void
  +testHandleConfigWithViewConfig() void
  +testHandleConfigWithInvalidCommand() void
  +testUpdateIpConfigWithValidInput() void
  +testUpdateTimeConfigWithValidInput() void
  +testUpdateIpConfigWithEmptyInput() void
  +testUpdateTimeConfigWithEmptyInput() void
  +testUpdateIpConfigWithNonNumericInput() void
  +testUpdateTimeConfigWithNonNumericInput() void
  +testUpdateIpConfigWithZeroInput() void
  +testUpdateTimeConfigWithZeroInput() void
  +testUpdateIpConfigWithNegativeInput() void
  +testUpdateTimeConfigWithNegativeInput() void
}

class CommandHandlerTest {
  -ByteArrayOutputStream outputStream
  -CommandHandler commandHandler
  -PrintStream originalOut
  -InputStream originalIn
  +setUp() void
  +tearDown() void
  +testHelpCommand() void
  +testExitCommand() void
  +testVersionCommand() void
  +testInvalidCommand() void
  +testAnalyseCommand() void
  +testAlertsCommandWhenAlertsExist() void
  +testAlertsCommandWhenNoAlertsExist() void
  +testReportCommand() void
  +testConfigCommand() void
  +testSummaryCommand() void
  +testValidCapitalLettersCommand() void
  +testInvalidCapitalLettersCommand() void
}

class CommandReportTest {
  -CommandAlerts commandAlerts
  -CommandReport commandReport
  -PrintStream originalOut
  -ByteArrayOutputStream outputStream
  -Alert alert
  ~Path testDirectoryPath
  +setUp() void
  +tearDown() void
  +testHandleReportWithValidPath() void
  +testHandleReportWithQuotes() void
  +testHandleReportWithPathContainingSpaces() void
  +testHandleReportWithMismatchedQuotes() void
  +testHandleReportWithEmptyPath() void
  +testHandleReportWithNonexistentDirectory() void
  +testHandleReportWithNoAlerts() void
}

class CommandSummaryTest {
  -CommandAlerts commandAlerts
  -CommandSummary commandSummary
  -ParseResult parseResult
  -ByteArrayOutputStream outputStream
  -PrintStream originalOutput
  -String eventDetails
  +setUp() void
  +tearDown() void
  +testUpdateSummaryWithEntries() void
  +testUpdateSummaryWithEmptyParseResult() void
  +testHandleSummaryDisplaysSummary() void
}

class DetectionEngineTest {
  -DetectionEngine detectionEngine
  -DetectionConfig detectionConfig
  -String eventDetails
  +setUp() void
  +testDetectionEngineInitialisesWithDefaultRules() void
  +testDetectWithEmptyLogEntries() void
  +testDetectWithNoMatchingRules() void
  +testDetectWithRepeatedFailureRule() void
  +testDetectWithSuccessAfterRepeatedFailureRule() void
  +testDetectWithBothRules() void
  +testDetectWithCustomConfig() void
}

class RepeatedFailureRuleTest {
  -DetectionConfig detectionConfig
  -RepeatedFailureRule repeatedFailureRule
  -String eventDetails
  +setUp() void
  +testDetectRepeatedFailedLoginsAtThreshold() void
  +testDetectRepeatedFailedLoginsBelowThreshold() void
  +testDetectRepeatedFailedLoginsAboveThreshold() void
  +testDetectRepeatedFailedLoginsOutsideTimeWindow() void
  +testDetectRepeatedFailedLoginsFromDifferentIps() void
  +testDetectRepeatedFailedLoginsWithDifferentUsernames() void
  +testDetectRepeatedFailedLoginsWithSuccessfulLogin() void
  +testDetectRepeatedFailedLoginsAcrossMidnight() void
  +testDetectRepeatedFailedLoginsAcrossNewYear() void
  +testDetectRepeatedFailedLoginsAtExactTimeWindowBoundary() void
  +testDetectWithEmptyLogEntries() void
}

class SuccessAfterRepeatedFailureRuleTest {
  -DetectionConfig detectionConfig
  -SuccessAfterRepeatedFailureRule successAfterRepeatedFailureRule
  -String eventDetails
  +setUp() void
  +testDetectSuccessfulLoginAtFailureThreshold() void
  +testDetectSuccessfulLoginBelowFailureThreshold() void
  +testDetectSuccessfulLoginAboveFailureThreshold() void
  +testDetectSuccessfulLoginOutsideTimeWindow() void
  +testDetectSuccessfulLoginFromDifferentIps() void
  +testDetectSuccessfulLoginResetsFailureCounter() void
  +testDetectMultipleSuccessfulLoginsAfterFailures() void
  +testDetectSuccessfulLoginAcrossMidnight() void
  +testDetectSuccessfulLoginAcrossNewYear() void
  +testDetectSuccessfulLoginAtExactTimeWindowBoundary() void
  +testDetectWithEmptyLogEntries() void
}

class LogParserTest {
  -LogParser logParser
  -ParseResult parseResult
  +setUp() void
  +tearDown() void
  +testParseLogFileWithValidSshLogEntry() void
  +testParseLogFileWithEmptyLogFile() void
  +testParseLogFileWithMalformedLogFile() void
  +testParseLogFileWithUnrecognisedLogFile() void
  +testParseLogFileWithOtherSSHLogFile() void
  +testParseLogFileWithMixedLogFile() void
  +testParseLogFileWithValidIpv4Address() void
  +testParseLogFileWithLowerBoundaryIpv4Address() void
  +testParseLogFileWithUpperBoundaryIpv4Address() void
  +testParseLogFileWithTooFewOctetsIpv4Address() void
  +testParseLogFileWithTooManyOctetsIpv4Address() void
  +testParseLogFileWithNonNumericIpv4Address() void
  +testParseLogFileWithOctetAbove255Ipv4Address() void
  +testParseLogFileWithNegativeOctectIpv4Address() void
  +testParseLogFileWithEmptyOctectIpv4Address() void
  +testParseLogFileWithMissingIpv4Address() void
  +testParseLogFileWithValidDate() void
  +testParseLogFileWithLeapYearDate() void
  +testParseLogFileWithInvalidDate() void
  +testParseLogFileWithMissingDate() void
  +testParseLogFileWithValidTime() void
  +testParseLogFileWithMidnightTime() void
  +testParseLogFileWithEndOfDayTime() void
  +testParseLogFileWithHourAbove23() void
  +testParseLogFileWithMinuteAbove59() void
  +testParseLogFileWithSecondAbove59() void
  +testParseLogFileWithMissingTime() void
  +testParseLogFileWithValidUsername() void
  +testParseLogFileWithAlphanumericUsername() void
  +testParseLogFileWithRootUsername() void
  +testParseLogFileWithMissingUsername() void
  +testParseLogFileWithEmptyUsername() void
  +testParseLogFileWithValidPasswordAuthenticationMethod() void
  +testParseLogFileWithValidPublicKeyAuthenticationMethod() void
  +testParseLogFileWithValidKeyboardInteractiveAuthenticationMethod() void
  +testParseLogFileWithMissingAuthenticationMethod() void
  +testParseLogFileWithMissingForKeyword() void
  +testParseLogFileWithMissingAuthenticationResult() void
  +testParseLogFileWithBlankAuthenticationMethod() void
  +testParseLogFileWithValidSourcePort() void
  +testParseLogFileWithLowerBoundSourcePort() void
  +testParseLogFileWithUpperBoundSourcePort() void
  +testParseLogFileWithNegativeSourcePort() void
  +testParseLogFileWithSourcePortAboveMaximum() void
  +testParseLogFileWithNonNumericSourcePort() void
  +testParseLogFileWithAlphanumericSourcePort() void
  +testParseLogFileWithDecimalSourcePort() void
  +testParseLogFileWithMissingSourcePort() void
  +testParseLogFileWithEmptySourcePort() void
  +testParseLogFileWithSsh2Protocol() void
  +testParseLogFileWithSsh1Protocol() void
  +testParseLogFileWithSsh3Protocol() void
  +testParseLogFileWithUnrecognisedSshProtocol() void
  +testParseLogFileWithMissingSshProtocol() void
  +testParseLogFileWithEmptySshProtocol() void
  +testParseLogFileWithSuccessfulLoginEvent() void
  +testParseLogFileWithFailedLoginEvent() void
  +testParseLogFileWithUnrecognisedEventType() void
}

CommandAlertsTest ..> CommandAlerts
CommandAlertsTest ..> Alert
CommandAnalysisTest ..> CommandAnalysis
CommandAnalysisTest ..> CommandAlerts
CommandAnalysisTest ..> CommandConfig
CommandAnalysisTest ..> CommandSummary
CommandConfigTest ..> CommandConfig
CommandHandlerTest ..> CommandHandler
CommandReportTest ..> CommandAlerts
CommandReportTest ..> CommandReport
CommandReportTest ..> Alert
CommandSummaryTest ..> CommandAlerts
CommandSummaryTest ..> CommandSummary
CommandSummaryTest ..> ParseResult
DetectionEngineTest ..> DetectionEngine
DetectionEngineTest ..> DetectionConfig
RepeatedFailureRuleTest ..> DetectionConfig
RepeatedFailureRuleTest ..> RepeatedFailureRule
SuccessAfterRepeatedFailureRuleTest ..> DetectionConfig
SuccessAfterRepeatedFailureRuleTest ..> SuccessAfterRepeatedFailureRule
LogParserTest ..> LogParser
LogParserTest ..> ParseResult
```
Notes
`+` means public, `-` means private, `#` means protected and `~` means package-private.
Inheritance is shown with a generalisation arrow; associations, dependencies, aggregation and composition use their relationship arrows.