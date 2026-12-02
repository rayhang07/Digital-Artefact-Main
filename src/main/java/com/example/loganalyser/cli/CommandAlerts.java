package com.example.loganalyser.cli;

// import necessary util and packages
import java.util.ArrayList;
import java.util.List;

import com.example.loganalyser.model.Alert;
import com.example.loganalyser.reporting.CliAlertFormatter;

// Class to store all alerts and display alerts that are linked to the current analysis. This has been justified to be segmented from detection for modularity and strong seperation of duties between components of the applicatoin
public class CommandAlerts {

    // List to store all alerts. The choice of an array list is justified over a static array because it allows for dynamic resizing and efficient addition of elements, as the number of alerts will vary during runtime. It is also a private field for encapsulation, ensuring this list can only be accessed through its getter, ensuring it cannot be directly modified, maintaining integrity
    private final List<Alert> alerts = new ArrayList<>();

    // Method to add alerts to list, this is justified as there should be a specific method to add alerts so the list cannot be directly modified, ensuring integrity of data
    public void addAlerts(List<Alert> newAlerts) {

        // Loop through all alerts. A for each loop is used here over a while or do while as number of alerts is finite and known. The for each also allows for better handling because it is easier to read and reduces risk of errors in iterating
        for (Alert alert : newAlerts) {

            // If the alert is not already stored in the list add it, this is to prevent duplicate alerts
            if (!alerts.contains(alert)) {
                alerts.add(alert);
            }
        }
    }

    // Method to display alerts (when analysing)
    public void displayAlerts(List<Alert> alerts) {

        // If alerts are empty, display a message indicating theyre empty. This validation is justified as it prevents unnecessary processing as well as clear feedback to the user to ensure that errors are handled accordingly.
        if (alerts.isEmpty()) {
            System.out.println("No alerts detected.");
            return;
        }

        // If not empty instantiate the alertformatter class 
        CliAlertFormatter alertFormatter = new CliAlertFormatter();

        // Loop through all alerts and use the formatter to format them to display to the user, for each is used as number of alerts is finite and known
        for (Alert alert : alerts) {
            System.out.println(alertFormatter.formatAlert(alert));
        }
    }

    // Method to handle alerts (from the alerts command)
    public void handleAlerts() {

        // If alerts are empty, display a message indicating theyre empty. This validation is justified as it prevents unnecessary processing as well as clear feedback to the user to ensure that errors are handled accordingly.
        if (alerts.isEmpty()) {
            System.out.println("No alerts available.");
            return;
        }
        // If not empty instantiate the alertformatter class 
        CliAlertFormatter alertFormatter = new CliAlertFormatter();

        // Loop through all alerts and use the formatter to format them to display to the user, for each is used as number of alerts is finite and known       
        for (Alert alert : alerts) {
            System.out.println(alertFormatter.formatAlert(alert));
        }
    }

    // Getter to return the list of alerts so that they can be used when analysing or displaying alerts. The getter is justified as it allows for the control over the list of alerts meaning it cannot ever be directly modified and other classes can access the list without modifying, ensuring integrity
    public List<Alert> getAlerts() {
        return alerts;
    }
}
