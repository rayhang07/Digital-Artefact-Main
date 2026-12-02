Java Security Log Analyser — Class Diagram

Application classes
```mermaid
classDiagram
direction TB

class Main {
  +main(args: String[]) void
}

class CommandAlerts {
  -List~Alert~ alerts
  +addAlerts(newAlerts: List~Alert~) void
  +displayAlerts(alerts: List~Alert~) void
  +handleAlerts() void
  +getAlerts() List~Alert~
}

class CommandAnalysis {
  -String GREEN
  -String RED
  -String RESET
  -CommandConfig commandConfig
  -CommandSummary commandSummary
  +CommandAnalysis(commandConfig: CommandConfig, commandSummary: CommandSummary)
  +handleAnalysis(cliScanner: Scanner, commandAlerts: CommandAlerts) void
  -verifyLogFilePath(logFilePath: String) boolean
  -analysisComplete(logEntries: int, malformedEntries: int, unrecognisedEntries: int, otherSshEntries: int, alerts: List~Alert~) void
}

class CommandConfig {
  -DetectionConfig detectionConfig
  +handleConfig(cliScanner: Scanner) void
  +updateIpConfig(cliScanner: Scanner) void
  +updateTimeConfig(cliScanner: Scanner) void
  +getDetectionConfig() DetectionConfig
  +viewConfig() void
}

class CommandHandler {
  -String CYAN
  -String GREEN
  -String RESET
  -CommandAnalysis commandAnalysis
  -CommandAlerts commandAlerts
  -CommandReport commandReport
  -CommandConfig commandConfig
  -CommandSummary commandSummary
  +CommandHandler()
  +CommandHandler(commandAnalysis: CommandAnalysis, commandAlerts: CommandAlerts)
  +runCli() void
  -handleCommand(command: String, cliScanner: Scanner) void
  -displayWelcomeBanner() void
  -displayHelp() void
  -displayVersion() void
}

class CommandReport {
  -CommandAlerts commandAlerts
  +CommandReport(commandAlerts: CommandAlerts)
  +handleReport(cliScanner: Scanner) void
  -verifyReportPath(reportFilePath: String) boolean
}

class CommandSummary {
  -int totalLogEntries
  -int totalMalformedEntries
  -int totalUnrecognisedEntries
  -int totalOtherSSHEntries
  -CommandAlerts commandAlerts
  +CommandSummary(commandAlerts: CommandAlerts)
  +handleSummary() void
  +updateSummary(parseResult: ParseResult) void
  -displaySummary() void
}

class DetectionConfig {
  -int ipFailureThreshold
  -int timeFailureThreshold
  +DetectionConfig(ipFailureThreshold: int, timeFailureThreshold: int)
  +DetectionConfig()
  +getIpFailureThreshold() int
  +getTimeFailureThreshold() int
}

class DetectionEngine {
  -List~DetectionRule~ detectionRules
  -DetectionConfig detectionConfig
  +DetectionEngine(detectionConfig: DetectionConfig)
  +detect(logEntries: List~LogEntry~) List~Alert~
  -defaultRules() void
  +getDetectionRules() List~DetectionRule~
}

class DetectionRule {
  <<abstract>>
  -DetectionRuleType ruleType
  -String ruleName
  -String ruleDescription
  +DetectionRule(ruleType: DetectionRuleType, ruleName: String, ruleDescription: String)
  +getRuleType() DetectionRuleType
  +getRuleName() String
  +getRuleDescription() String
  +detect(logEntries: List~LogEntry~) List~Alert~
  #isWithinTimeWindow(firstDate: MonthDay, firstTime: LocalTime, lastDate: MonthDay, lastTime: LocalTime, timeThreshold: int) boolean
  #createAlert(sourceIp: String, logEntry: LogEntry, failedAttemptCount: int) Alert
}

class RepeatedFailureRule {
  -DetectionConfig detectionConfig
  +RepeatedFailureRule(detectionConfig: DetectionConfig)
  +detect(logEntries: List~LogEntry~) List~Alert~
}

class SuccessAfterRepeatedFailureRule {
  -DetectionConfig detectionConfig
  +SuccessAfterRepeatedFailureRule(detectionConfig: DetectionConfig)
  +detect(logEntries: List~LogEntry~) List~Alert~
}

class Alert {
  -DetectionRuleType ruleType
  -String ruleName
  -String sourceIp
  -String ruleDescription
  -int failedAttemptCount
  -String username
  -MonthDay date
  -LocalTime time
  -String eventDetails
  +Alert(ruleType: DetectionRuleType, ruleName: String, sourceIp: String, ruleDescription: String, failedAttemptCount: int, username: String, date: MonthDay, time: LocalTime, eventDetails: String)
  +equals(object: Object) boolean
  +hashCode() int
  +getSourceIp() String
  +getUsername() String
  +getDate() MonthDay
  +getTime() LocalTime
  +getRuleType() DetectionRuleType
  +getRuleName() String
  +getRuleDescription() String
  +getFailedAttemptCount() int
  +getEventDetails() String
}

class LogEntry {
  -EventType eventType
  -String sourceIp
  -String username
  -MonthDay date
  -LocalTime time
  -String eventDetails
  +LogEntry(eventType: EventType, sourceIp: String, username: String, date: MonthDay, time: LocalTime, eventDetails: String)
  +getEventType() EventType
  +getSourceIp() String
  +getUsername() String
  +getDate() MonthDay
  +getTime() LocalTime
  +getEventDetails() String
}

class ParseResult {
  -List~LogEntry~ logEntries
  -List~String~ malformedEntries
  -List~String~ unrecognisedEntries
  -List~String~ otherSSHEntries
  +ParseResult(logEntries: List~LogEntry~, malformedEntries: List~String~, unrecognisedEntries: List~String~, otherSSHEntries: List~String~)
  +getLogEntries() List~LogEntry~
  +getMalformedEntries() List~String~
  +getUnrecognisedEntries() List~String~
  +getOtherSSHEntries() List~String~
}

class LogParser {
  -isSshLogEntry(logEntry: String) boolean
  +parseLogFile(logFilePath: Path) ParseResult
  +determineEventType(logEntry: String) EventType
  -extractSourceIp(logEntry: String) String
  -extractDate(logEntry: String) MonthDay
  -extractTime(logEntry: String) LocalTime
  -extractUsername(logEntry: String) String
  -extractAuthenticationMethod(logEntry: String) String
  -extractSourcePort(logEntry: String) String
  -extractSshProtocol(logEntry: String) String
  -eventDetails(logEntry: String) String
}

class CliAlertFormatter {
  -String RED
  -String RESET
  +formatAlert(alert: Alert) String
}

class PdfAlertFormatter {
  +formatPdf(alerts: List~Alert~, pathToDirectory: Path) void
}

Main ..> CommandHandler : starts

CommandHandler *-- CommandAnalysis
CommandHandler *-- CommandAlerts
CommandHandler *-- CommandReport
CommandHandler *-- CommandConfig
CommandHandler *-- CommandSummary
CommandAnalysis *-- CommandConfig
CommandAnalysis *-- CommandSummary
CommandAnalysis ..> CommandAlerts
CommandConfig *-- DetectionConfig
CommandReport *-- CommandAlerts
CommandSummary *-- CommandAlerts
CommandSummary ..> ParseResult
CommandAlerts o-- Alert

DetectionEngine o-- DetectionRule
DetectionEngine *-- DetectionConfig
RepeatedFailureRule --|> DetectionRule
SuccessAfterRepeatedFailureRule --|> DetectionRule
RepeatedFailureRule *-- DetectionConfig
SuccessAfterRepeatedFailureRule *-- DetectionConfig
DetectionRule ..> LogEntry
DetectionRule ..> Alert

LogParser ..> ParseResult
ParseResult o-- LogEntry
CliAlertFormatter ..> Alert
PdfAlertFormatter ..> Alert
```
Notes
`+` means public, `-` means private, `#` means protected and `~` means package-private.
Inheritance is shown with a generalisation arrow; associations, dependencies, aggregation and composition use their relationship arrows.

# Architecture and Design Rationale

## 1. Architectural Overview

The application follows a modular, object-oriented architecture in which responsibilities are divided between distinct classes and packages. Rather than placing parsing, detection, command handling and report generation into a single class, each component is responsible for a specific part of the application's functionality.

This separation was chosen to reduce coupling, improve maintainability and make individual components easier to test and extend. For example, changes to the way log entries are parsed should not require changes to the detection algorithms, because the detection engine operates on structured `LogEntry` objects rather than raw log strings.

The architecture can be understood through four main stages:

1. **Application entry and command handling:** The application starts through `Main`, which delegates command processing to `CommandHandler`. The command handler directs the user's input to the appropriate command class.
2. **Log parsing:** The relevant command uses `LogParser` to process log files. Parsed information is represented using `LogEntry` objects, while `ParseResult` provides a structured way to return the results of parsing, including valid entries and parsing errors.
3. **Detection and alert generation:** The structured log entries are passed to `DetectionEngine`, which executes the available detection rules. Each rule evaluates the entries for a particular security-related behaviour and generates `Alert` objects when its conditions are met.
4. **Output and reporting:** The resulting alerts are presented through the appropriate reporting component. Separate formatters support terminal output and PDF generation, allowing the same alert data to be represented in different formats.

This flow ensures that data is progressively transformed from raw input into structured records, then analysed and finally presented to the user.

## 2. Application Flow and Architectural Reasoning

The direction of the application's flow was designed to reflect the logical stages of log analysis. Each stage receives information from the preceding stage and passes an appropriate result to the next component.

### Application entry and command handling

`Main` acts as the application's entry point. Its responsibility is to initiate the application rather than contain the logic for every available command. This keeps the entry point small and prevents it from becoming responsible for unrelated application functionality.

`CommandHandler` acts as the central point for interpreting and dispatching user commands. Individual command classes handle the operations themselves, such as analysis, configuration, alert viewing, report generation and summary output.

This approach avoids placing all command implementations into one large class. Separating commands means that functionality can be modified or extended independently, reducing the risk that changes to one operation will affect others.

For example, adding another reporting option should primarily involve introducing or extending the relevant command and reporting functionality, rather than substantially changing the application's entry point.

### Parsing and data transformation

The parsing stage is deliberately separated from detection. Raw log files contain textual information, whereas detection rules need consistent, structured data to evaluate.

`LogParser` is responsible for interpreting the input and extracting relevant information. Once parsed, the information is represented by `LogEntry` objects. This creates a consistent representation of log events that can be used throughout the rest of the application.

`ParseResult` provides a structured result from the parsing operation. Keeping valid entries and parsing problems separate allows the application to retain successfully parsed information without silently discarding information about malformed or unrecognised input.

This is preferable to combining parsing and detection into one operation. Doing so would make the detection logic dependent on the structure of raw log strings, making it harder to maintain and potentially requiring changes to detection rules whenever the input format changes.

### Detection and alert generation

`DetectionEngine` coordinates the execution of the available detection rules. It is not responsible for implementing every detection algorithm itself. Instead, it works with the common `DetectionRule` interface, allowing individual rule classes to provide their own detection behaviour.

The concrete rules, including `RepeatedFailureRule` and `SuccessfulLoginAfterRepeatedFailureRule`, implement this shared contract.

This means the engine can work with different detection rules through the same interface without needing to know the internal implementation of each rule. It can therefore coordinate multiple detection algorithms while keeping their individual logic separate.

When a rule identifies behaviour that meets its detection criteria, it produces an `Alert` containing structured information about the event. This allows the result of detection to be stored and processed independently of how it will eventually be displayed.

### Reporting and output

The reporting stage is separated from detection because identifying a security event and presenting that event are two different responsibilities.

The `Alert` class represents the information associated with a detection. It does not need to know whether that information will be displayed in the terminal or written into a PDF document.

Instead, separate formatting classes handle the presentation. `CliAlertFormatter` formats alerts for terminal output, while `PdfAlertFormatter` handles their representation in PDF reports.

This means the same alert information can be reused across different output formats without duplicating the detection logic or changing the underlying alert model.

It also makes future output formats easier to introduce. For example, a JSON formatter could potentially be added without requiring changes to the detection rules.

## 3. Object-Oriented Design Choices

The application uses several object-oriented principles to organise responsibilities, reduce dependencies and support future development.

### Encapsulation

Encapsulation is used to keep data and the operations associated with that data within appropriate classes. For example, `LogEntry` represents the information associated with an individual log event, while `Alert` represents the information associated with a detected security event.

This prevents the application from relying on loosely organised collections of unrelated values being passed between components. Instead, related information is grouped into meaningful objects.

Encapsulation also helps control how internal state is accessed and modified. Where appropriate, fields should be kept private and exposed through methods, reducing the possibility of other classes changing an object's internal state unexpectedly.

### Abstraction

The `DetectionRule` interface provides an abstraction for detection behaviour. It defines the common functionality expected from a detection rule without specifying how each rule must implement its algorithm.

This separates the concept of a detection rule from the implementation of any particular detection method.

For example, the engine can execute a repeated-failure rule and a successful-login-after-repeated-failure rule without containing the individual algorithms for either one.

This is useful because the engine depends on the abstraction rather than the implementation details of specific rules.

### Polymorphism

Polymorphism is demonstrated through the use of the `DetectionRule` interface.

Different concrete rule classes implement the same interface but provide different behaviour. The detection engine can therefore interact with each rule through the common interface, while Java executes the implementation belonging to the actual rule object.

This avoids the need for the engine to contain extensive conditional logic to identify and execute each individual rule type.

It also improves extensibility: an additional detection rule can implement the interface and be incorporated into the engine without requiring the engine to understand its internal algorithm.

### Inheritance and interface implementation

The application primarily uses interface implementation to establish common behaviour between detection rules, rather than relying on a large class inheritance hierarchy.

This is appropriate because the detection rules share a common purpose and contract, but their internal algorithms may be substantially different.

Using an interface avoids forcing different detection algorithms into an inheritance structure where they might have little shared implementation. It also allows the engine to depend on a common abstraction while each rule remains independently implemented.

### Composition and dependency management

The application uses object references and constructor parameters to allow components to work together without directly creating every dependency internally.

For example, command classes can receive the objects they need through their constructors. This allows dependencies to be supplied when the application is assembled, rather than making each class responsible for constructing and managing all the objects it uses.

The shared alert collection is particularly important. The alert-viewing and report-generation functionality must operate on the same alert data. Passing the same `CommandAlerts` instance to the relevant components ensures that alerts generated during analysis are available to subsequent operations.

If the report command created a separate `CommandAlerts` instance, it would operate on a different collection and could produce an empty report despite alerts having already been detected.

This demonstrates why dependency management is important: components must share the appropriate application state without unnecessarily duplicating it.

## 4. Key Class Design Decisions and Justifications

| Class / Component | Design decision | Architectural reasoning and justification |
|---|---|---|
| `Main` | Separate application entry point from command processing. | Keeps the entry point focused on starting the application rather than containing the implementation of every operation. This reduces responsibility and makes the application easier to navigate and maintain. |
| `CommandHandler` | Centralise command interpretation and dispatch. | Provides a consistent location for directing user input to the appropriate command. Without this separation, command interpretation and execution would become mixed together, increasing complexity as more commands are introduced. |
| Individual command classes | Give each command its own class. | Each command represents a distinct application operation. Separating them means that analysis, configuration, reporting and summary functionality can be modified independently, rather than creating one large class containing unrelated operations. |
| `LogParser` | Isolate file parsing from the rest of the application. | Parsing involves interpreting raw text, extracting fields and handling malformed input. Keeping this responsibility separate means that changes to the input format do not need to affect detection or reporting functionality. |
| `ParseResult` | Represent the outcome of parsing using a dedicated object. | A parsing operation can produce both valid entries and errors. A dedicated result object allows both outcomes to be returned together in a structured form, rather than losing information or relying on unrelated return values. |
| `LogEntry` | Represent each successfully parsed log event as an object. | Groups related event information into a consistent data structure. This makes log information easier to pass between components and allows detection rules to operate on meaningful fields instead of repeatedly interpreting raw strings. |
| `DetectionEngine` | Coordinate detection rules without implementing each algorithm itself. | Keeps the orchestration of detection separate from the individual detection algorithms. This reduces coupling and allows the engine to work with multiple rule implementations through a shared interface. |
| `DetectionRule` | Define a common interface for detection algorithms. | Establishes a consistent contract that each rule must implement. This allows polymorphism and means that the engine does not need to depend on the internal details of individual detection algorithms. |
| `RepeatedFailureRule` | Implement repeated authentication-failure detection independently. | Keeps the conditions and logic for identifying repeated failures within one dedicated class. This makes the rule easier to understand, test and modify without affecting other detection behaviour. |
| `SuccessfulLoginAfterRepeatedFailureRule` | Implement successful authentication following repeated failures as a separate rule. | Although it uses related authentication information, it identifies a different security pattern. Separating it prevents the two detection algorithms from becoming unnecessarily intertwined and allows their conditions to evolve independently. |
| `DetectionConfig` | Store configurable detection thresholds separately from detection algorithms. | Keeps configuration values out of the detection logic. This makes thresholds easier to change without modifying the algorithm itself and supports different detection configurations without duplicating rule implementations. |
| `Alert` | Represent detection results as structured objects. | Separates the information produced by detection from its eventual presentation. The same alert can be reused by terminal output and PDF reporting without duplicating or changing the detection result. |
| `CliAlertFormatter` | Handle terminal formatting separately from alert generation. | Prevents presentation-specific code from being embedded within the detection rules or alert model. This makes terminal output easier to modify without affecting the underlying detection behaviour. |
| `PdfAlertFormatter` | Handle PDF formatting independently from detection. | PDF generation has different presentation and file-handling requirements from terminal output. Keeping this functionality separate prevents PDF-specific implementation details from spreading throughout the application and allows the reporting format to evolve independently. |

## 5. Relationships Between Components

The relationships in the class diagram represent how the application is organised and how information moves between its components.

**Command handling and command execution:** `CommandHandler` directs operations to individual command classes. This separates the responsibility of interpreting a user's request from carrying out the requested operation.

**Parsing and structured data:** `LogParser` produces a `ParseResult`, which contains the results of parsing and the relevant `LogEntry` objects. This means subsequent components can work with structured data rather than raw input.

**Detection engine and detection rules:** `DetectionEngine` uses the `DetectionRule` abstraction to execute concrete detection rules. The interface provides the common contract, while the concrete classes provide the individual implementations.

**Detection rules and alerts:** Detection rules produce `Alert` objects when their conditions are satisfied. The alert model provides a common representation of the results, regardless of which rule identified the behaviour.

**Alerts and formatters:** The formatting classes consume alert information and transform it into the appropriate output representation. This keeps the data model independent of the presentation layer.

## 6. Maintainability, Extensibility and Trade-offs

The architecture prioritises separation of concerns and the ability to extend functionality without unnecessarily modifying existing components.

For example, adding another detection algorithm should primarily involve implementing the `DetectionRule` interface and making the new rule available to the detection engine. The existing rules should not need to be rewritten simply because another rule has been introduced.

Similarly, adding another output format could involve creating another formatter that consumes the existing `Alert` objects. The detection algorithms would remain independent of that change.

There are trade-offs to this approach. Splitting functionality across multiple classes introduces additional files, object references and interactions. For a very small application, placing more functionality into fewer classes might initially appear simpler. However, as the number of detection rules, commands and reporting options increases, a less modular design would become harder to maintain and test.

The chosen structure therefore aims to balance the initial complexity of having multiple components against the longer-term benefits of having clearly defined responsibilities and reusable functionality.

## 7. Scope of the Class Diagram

The class diagram above focuses on the production architecture of the application. Test classes are excluded because the purpose of this diagram is to explain the structure and relationships of the application at runtime, rather than document its testing implementation.

The tests are documented separately through the testing strategy and test cases. This keeps the class diagram focused on the main application design while still allowing the testing approach to be explained independently.



