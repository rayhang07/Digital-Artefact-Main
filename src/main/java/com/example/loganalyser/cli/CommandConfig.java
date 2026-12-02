package com.example.loganalyser.cli;

//import scanner to obtain user inputs
import java.util.Scanner;

import com.example.loganalyser.config.DetectionConfig;

// This class is utilised to provide the functionality for the config command in order to view or update configuration settings, it is justified as it provides its own logic to handling the configuration meaning that it remains segmented and modular.
public class CommandConfig {

    // private field to instantiate a config option for encapsulation, ensuring that it can only be accessed through getters
    private DetectionConfig detectionConfig = new DetectionConfig();

    // method to handle the configuration command
    public void handleConfig(Scanner cliScanner) {

        // display banner for config menu and options
        System.out.println("\n============================================================");
        System.out.println("                       CONFIG MENU");
        System.out.println("============================================================");
        System.out.println("1.View config: see current failure thresholds\n" + "2.Set IP failure threshold: set a new IP failure threshold\n" + "3.Set time failure threshold: set a new time failure threshold\n");

        // stores the users input as a string forces it to lowercase to prevent case sensitive issues and trims and leading spaces
        String choice = cliScanner.nextLine().toLowerCase().trim();

        // create a variable to store the users choice as a int
        int option;

        // use a try block to parse the user input into an integer, this is justified as itensures proper validation of data types
        try {
            option = Integer.parseInt(choice);
        } // if parsing fails, catch an exception and display message that the ip needs to be a valid int, this ensures the user cannot input non numerical values, this is justified as it allows for inputs to be validating correctly and prevents unexpected errors  through graceful handling which could crash the applicatoin.
        catch (NumberFormatException e) {
            System.out.println("\nChoice must be a valid integer");
            return;
        }
        // a switch case is utilised rather than if else statements to handle the users inputs as there is a defined set of options therefore each option can be mapped to a separate case with all other cases handled by the default block
        switch (option) {

            // each case calls upon its own method rather than implementing the logic directly to ensure that each case can be handled separately and its method can be written and tested independently
            // view config calls the view config method to display existing configuration
            case 1:
                viewConfig();
                break;

            // set ip failure threshold calls the update ip method to handle updating ip config
            case 2:
                updateIpConfig(cliScanner);
                break;

            // set time failure threshold calls the update time method to handle updating time config
            case 3:
                updateTimeConfig(cliScanner);
                break;

            // any other inputs lead to an error message, this ensures that the user cannot input invalid options which could cause unexpected errors.
            default:
                System.out.println("Invalid operation");
        }
    }

    // method to update ip, taking the scanner as a parameter
    public void updateIpConfig(Scanner cliScanner) {

        // prompts user for input
        System.out.println("\nEnter new IP failure threshold");

        // store the current ip threshold using the getter
        int currentIpThreshold = detectionConfig.getIpFailureThreshold();

        // take the users input and store it as a string, sanitising the input
        String ipThreshold = cliScanner.nextLine().trim();

        // create a variable to store the new threshold 
        int newIpThreshold;

        // reject empty inputs, this is to ensure that the user cannot enter an empty threshold which could cause applicatoin to bheave unexpectedly. This is justified as it allows for proper input handling
        if (ipThreshold.isEmpty()) {
            System.out.println("Unable to update config: IP threshold cannot be empty");
            return;
        }

        // use a try block to parse the user input into an integer, this ensures proper validation of data types meaning the user cannot enter an invalid type
        try {
            newIpThreshold = Integer.parseInt(ipThreshold);
        } // if parsing fails, catch an exception and display message that the ip needs to be a valid int, this ensures the user cannot input non numerical values, a try catch is justified as it allows for handling errors gracefully
        catch (NumberFormatException e) {
            System.out.println("\nUnable to update config: IP threshold must be a valid integer");
            return;
        }

        // if successfully parsed, try to update the config with the new ip but maintain the current time threshold, and display the successful change showing what the threshold has changed to/from
        try {
            detectionConfig = new DetectionConfig(newIpThreshold, detectionConfig.getTimeFailureThreshold());
            System.out.println("\nConfig updated sucessfully IP threshold: " + currentIpThreshold + " -> " + newIpThreshold);
        } // catch any exceptions to gracefully handle errors and provide the user with an error message to ensure they are aware of the failed operation, this is justified as it allows for proper handling of errors preventing unexpected behaviour
        catch (IllegalArgumentException e) {
            System.out.println("\nUnable to update config: " + e.getMessage());
        }

    }

    // method to update time, taking the scanner as a parameter
    public void updateTimeConfig(Scanner cliScanner) {

        // prompts user for input
        System.out.println("\nEnter new time failure threshold");

        // store the current time threshold 
        int currentTimeThreshold = detectionConfig.getTimeFailureThreshold();

        // take the users input and store it as a string
        String timeThreshold = cliScanner.nextLine().trim();

        // create a variable to store the new threshold 
        int newTimeThreshold;

        // reject empty inputs, this is to ensure that the user cannot enter an empty threshold which could cause applicatoin to bheave unexpectedly. This is justified as it allows for proper input handling
        if (timeThreshold.isEmpty()) {
            System.out.println("\nUnable to update config: Time threshold cannot be empty");
            return;
        }

        // use a try block to parse the user input into an integer, this ensures proper validation of data types meaning the user cannot enter an invalid type
        try {
            newTimeThreshold = Integer.parseInt(timeThreshold);
        } // catch any exceptions to gracefully handle errors and provide the user with an error message to ensure they are aware of the failed operation, this is justified as it allows for proper handling of errors preventing unexpected behaviour
        catch (NumberFormatException e) {
            System.out.println("\nUnable to update config: Time threshold must be a valid integer");
            return;
        }

        // if successfully parsed, try to update the config with the new time but maintain the current ip threshold, and display the successful change showing what the threshold has changed to/from
        try {
            detectionConfig = new DetectionConfig(detectionConfig.getIpFailureThreshold(), newTimeThreshold);
            System.out.println("\nConfig updated sucessfully Time Threshold: " + currentTimeThreshold + " -> " + newTimeThreshold);
        } // catch any exceptions to gracefully handle errors and provide the user with an error message to ensure they are aware of the failed operation, this is justified as it allows for proper handling of errors preventing unexpected behaviour
        catch (IllegalArgumentException e) {
            System.out.println("\nUnable to update config: " + e.getMessage());
        }

    }

    // getter to return the current config, this is justified because it ensures that the configuration thresholds can remain encapsulated and so cannot be directly modified or returned.
    public DetectionConfig getDetectionConfig() {
        return detectionConfig;
    }

    // method to display current config using getters, getters are used as it allows for individual attributes to remain encapsulated
    public void viewConfig() {
        System.out.println("\nIP failure threshold: " + detectionConfig.getIpFailureThreshold());
        System.out.println("Time Threshold " + detectionConfig.getTimeFailureThreshold());
    }

}
