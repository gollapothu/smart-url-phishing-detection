package com.phishing.detection.service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.springframework.stereotype.Service;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@Service
public class PythonMlService {

    private final HttpClient httpClient;

    private final JsonMapper jsonMapper;

    public PythonMlService() {

        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .build();

        this.jsonMapper = JsonMapper.builder().build();
    }

    public Map<String, Object> predict(String url) {

        try {

            // Convert URL into JSON request body
            String jsonBody = jsonMapper.writeValueAsString(
                    Map.of("url", url)
            );

            System.out.println("Sending JSON to Python: " + jsonBody);

            // Build HTTP request
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:8000/predict"))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(
                            HttpRequest.BodyPublishers.ofString(
                                    jsonBody,
                                    StandardCharsets.UTF_8
                            )
                    )
                    .build();

            // Send request to Python API
            HttpResponse<String> response = httpClient.send(
                    request,
                    HttpResponse.BodyHandlers.ofString(
                            StandardCharsets.UTF_8
                    )
            );

            System.out.println(
                    "Python HTTP Status: " + response.statusCode()
            );

            System.out.println(
                    "Python Raw Response: " + response.body()
            );

            // Check response status
            if (response.statusCode() < 200 ||
                    response.statusCode() >= 300) {

                throw new RuntimeException(
                        "Python ML API returned HTTP "
                                + response.statusCode()
                                + ": "
                                + response.body()
                );
            }

            // Convert Python JSON response into Java Map
            Map<String, Object> result = jsonMapper.readValue(
                    response.body(),
                    new TypeReference<Map<String, Object>>() {}
            );

            System.out.println("Python ML Response: " + result);

            return result;

        } catch (InterruptedException e) {

            Thread.currentThread().interrupt();

            throw new RuntimeException(
                    "Python ML request interrupted: " + e.getMessage(),
                    e
            );

        } catch (Exception e) {

            System.err.println(
                    "Python ML API Error: " + e.getMessage()
            );

            throw new RuntimeException(
                    "Python ML API request failed: " + e.getMessage(),
                    e
            );
        }
    }
}