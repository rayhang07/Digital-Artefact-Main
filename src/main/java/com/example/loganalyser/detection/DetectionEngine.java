package com.example.loganalyser.detection;

// Import necessary utils and packages
import java.util.ArrayList;
import java.util.List;

import com.example.loganalyser.config.DetectionConfig;
import com.example.loganalyser.model.Alert;
import com.example.loganalyser.model.LogEntry;

// This class is used to coordinate and execute the detection rules against entries. The justification for this is to separate the responsibility between the rules which define the structure of rules
public class DetectionEngine {

    // Stores the detection rules as private and used the list interface allowing for it to be instantiated as an array list later. This means that the list cannot be directly modified and cannot be reassigned later, ensuring that the detection rules cannot be changed and remain consistent through the applications detection preventing unexpected behaviours
    private final List<DetectionRule> detectionRules;

    // Stores the config in a private and final attribute of type detection config. This means that the config cannot be directly modified and cannot be reassigned later, ensuring that the it cannot be changed and remain consistent through the applications detection preventing unexpected behaviours
    private final DetectionConfig detectionConfig;

    // Initialises the detection engine with a configuration and registers the default detection rules.
    public DetectionEngine(DetectionConfig detectionConfig) {

        // Initialises engine with the shared config and also the detection rules list
        this.detectionConfig = detectionConfig;

        // The detection rules list uses the list interface and instantiates it as an array list to allow for it to grow dynamically. Although the number of rules is currently know this has been justfied to allow for the addition of new rules in the future easily without having to change the attributes within the engines class.
        this.detectionRules = new ArrayList<>();

        // Adds the default rules to our detection rules list to populate it with the 2 rules we need to detect against
        defaultRules();

    }

    // Executes every registered detection rule and combines their results into a single alert collection. This allows for alerts to be displayed and utilised
    public List<Alert> detect(List<LogEntry> logEntries) {

        // Instantiates a new alerts array list, a new array list is justified to ensure the alerts can be stored in a new list so that the full list of alerts cannot be modified seperating alerts that are currently being detected from previous alerts that are stored in the command alerts class.
        List<Alert> alerts = new ArrayList<>();

        // Iterate through the rules and calls the detect method to detect any instances of the rules being triggered and adds them to the alerts array list
        for (DetectionRule rule : detectionRules) {
            alerts.addAll(rule.detect(logEntries));
        }

        // returns the alerts array list for use
        return alerts;
    }

    // Method to establish the default rules to define which suspicious activities can be identified
    private void defaultRules() {

        // Creates a repeated failure rule to detect multiple failed SSH login attempts from the same IP address. 
        DetectionRule repeatedFailedSshRule = new RepeatedFailureRule(detectionConfig);

        // Adds the rule to the rules list with the engine so it is included in detection.
        detectionRules.add(repeatedFailedSshRule);

        // Creates a successful login rule to identify successful SSH logins following repeated failures.
        DetectionRule successfulLoginAfterFailuresRule = new SuccessAfterRepeatedFailureRule(detectionConfig);

        // Adds the rule to the rules list with the engine so it is included in detection.
        detectionRules.add(successfulLoginAfterFailuresRule);
    }

    // Getter to return the rules list, getter is used to ensure the rules remain encapsulated and cant be modified directly ensuring integrity of stored data
    public List<DetectionRule> getDetectionRules() {
        return new ArrayList<>(detectionRules);
    }
}
