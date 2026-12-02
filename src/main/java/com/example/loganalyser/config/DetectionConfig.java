package com.example.loganalyser.config;

// Stores configurable detection thresholds separately from detection logic to allow flexible rule configuration. The configuration class has been justified as it ensures the storage and validation of configurations is seperate from the updating configurations. It also means that new configuration options can be implemented easily without disruption to other detection logic
public class DetectionConfig {

    // Sets the minimum failed login attempts from one IP required to identify potentially suspicious activity. These remain private and also final that they cannot be modified after initialisation to ensure integrity of the configuration and prevent accidental modification
    private final int ipFailureThreshold;

    // Sets the maximum time window in minutes to identify concentrated failed login attempts. These remain private and also final that they cannot be modified after initialisation to ensure integrity of the configuration and prevent accidental modification
    private final int timeFailureThreshold;

    // Constructor to initialise custom thresholds and validates them to prevent invalid detection configurations.
    public DetectionConfig(int ipFailureThreshold, int timeFailureThreshold) {

        // Ensures that the thresholds cannot be negative or 0 for validation purposes. This validation is justified as it ensures that the user cannot assign values which would cause unexpected behvaiour to the detection logic and that the error is handled gracefully and presented to the user.
        if (ipFailureThreshold <= 0 || timeFailureThreshold <= 0) {
            throw new IllegalArgumentException("Threshold must be greater than 0");
        }

        // Assigns the supplied thresholds to the object's instance variables.
        this.ipFailureThreshold = ipFailureThreshold;
        this.timeFailureThreshold = timeFailureThreshold;
    }

    // Getters to retrieve Ip threshold, getters are used to ensure that the private fields remain encapsulated which means they cannot be directly modified which ensures its integrity due to accidental modification
    public int getIpFailureThreshold() {
        return ipFailureThreshold;
    }

    // Getters to retrieve Time threshold, getters are used to ensure that the private fields remain encapsulated which means they cannot be directly modified which ensures its integrity due to accidental modification
    public int getTimeFailureThreshold() {
        return timeFailureThreshold;
    }

    // Provides default thresholds so the detection engine can operate without user configuration, this provides a default config which is loaded on start and can be altered later. This is an example of constructor overloading (a type of polymorphism) which can be justified to allow the creation of a config on startup, without user input but also for custom configs to be set by the user later which allows for a flexible approach to configurations.
    public DetectionConfig() {
        this(5, 5);
    }

}
