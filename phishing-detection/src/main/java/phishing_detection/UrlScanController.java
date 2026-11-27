package com.phishing.detection;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

import org.springframework.web.bind.annotation.*;

import com.phishing.detection.entity.UrlScan;
import com.phishing.detection.repository.UrlScanRepository;
import com.phishing.detection.service.PythonMlService;
import com.phishing.detection.service.UrlExpansionService;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "http://localhost:5173")
public class UrlScanController {

    private final UrlScanRepository repository;
    private final UrlExpansionService expansionService;
    private final PythonMlService pythonMlService;

    public UrlScanController(
            UrlScanRepository repository,
            UrlExpansionService expansionService,
            PythonMlService pythonMlService) {

        this.repository = repository;
        this.expansionService = expansionService;
        this.pythonMlService = pythonMlService;
    }

    @PostMapping("/scan")
    public Map<String, Object> scanUrl(
            @RequestBody Map<String, String> request) {

        String url = request.get("url");

        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("URL cannot be empty");
        }

        url = url.trim();

        if (!url.matches("(?i)^https?://.+")) {
            url = "https://" + url;
        }

        String lowerUrl = url.toLowerCase();

        // STEP 1: Rule-based detection

        int ruleScore = 0;

        if (lowerUrl.contains("@")) {
            ruleScore += 30;
        }

        String[] suspiciousWords = {
            "login", "verify", "password", "account",
            "secure", "update", "signin", "confirm", "wallet"
        };

        for (String word : suspiciousWords) {
            if (lowerUrl.contains(word)) {
                ruleScore += 20;
                break;
            }
        }

        if (lowerUrl.startsWith("http://")) {
            ruleScore += 10;
        }

        if (expansionService.isShortenedUrl(url)) {
            ruleScore += 20;
        }

        if (lowerUrl.contains("xn--")) {
            ruleScore += 30;
        }

        String[] brands = {
            "paypal", "google", "amazon", "microsoft",
            "facebook", "instagram", "netflix", "apple"
        };

        for (String brand : brands) {
            if (lowerUrl.contains(brand)
                    && !lowerUrl.contains(brand + ".com")
                    && !lowerUrl.contains(brand + ".in")) {

                ruleScore += 30;
                break;
            }
        }

        ruleScore = Math.min(ruleScore, 100);

        // STEP 2: Python ML prediction

        Map<String, Object> mlResult = new HashMap<>();

        String mlStatus = "UNAVAILABLE";
        String mlPrediction = "NOT_AVAILABLE";
        String mlRiskLevel = "UNKNOWN";
        Object mlConfidence = 0;
        Object mlFeatures = null;
        Object mlModel = null;
        String mlError = null;

        int mlScore = 0;

        try {

            mlResult = pythonMlService.predict(url);

            mlStatus = "SUCCESS";

            Object predictionObject = mlResult.get("prediction");

            if (predictionObject != null) {
                mlPrediction = predictionObject.toString()
                        .toUpperCase();
            }

            Object riskObject = mlResult.get("riskLevel");

            if (riskObject != null) {
                mlRiskLevel = riskObject.toString()
                        .toUpperCase();
            }

            mlConfidence = mlResult.get("confidence");
            mlFeatures = mlResult.get("features");
            mlModel = mlResult.get("model");

            double confidence = 0;

            if (mlConfidence instanceof Number) {
                confidence = ((Number) mlConfidence).doubleValue();
            } else if (mlConfidence != null) {
                try {
                    confidence = Double.parseDouble(
                            mlConfidence.toString());
                } catch (NumberFormatException ignored) {
                    confidence = 0;
                }
            }

            // Convert ML output into a risk score.

            if (mlPrediction.contains("PHISHING")
                    || mlPrediction.contains("MALICIOUS")) {

                mlScore = Math.max(70,
                        (int) Math.round(confidence));

            } else if (mlPrediction.contains("SUSPICIOUS")) {

                mlScore = Math.max(40,
                        (int) Math.round(confidence));
            }

            if ("HIGH".equals(mlRiskLevel)) {
                mlScore = Math.max(mlScore, 70);
            } else if ("MEDIUM".equals(mlRiskLevel)) {
                mlScore = Math.max(mlScore, 40);
            }

            mlScore = Math.min(mlScore, 100);

        } catch (Exception e) {

            mlError = e.getMessage();
        }

        // STEP 3: Combine rule-based and ML scores

        int riskScore = Math.max(ruleScore, mlScore);

        // STEP 4: Final prediction

        String prediction;

        if (mlPrediction.contains("PHISHING")
                || mlPrediction.contains("MALICIOUS")) {

            prediction = "PHISHING";

        } else if (riskScore >= 40) {

            prediction = "SUSPICIOUS";

        } else {

            prediction = "NO_BASIC_INDICATORS";
        }

        // STEP 5: Final risk level

        String riskLevel = riskScore >= 70 ? "HIGH"
                : riskScore >= 40 ? "MEDIUM" : "LOW";

        // STEP 6: URL expansion information

        String expandedUrl = url;
        String expansionStatus = "NOT_REQUIRED";

        if (expansionService.isShortenedUrl(url)) {
            expansionStatus = "EXPANSION_FAILED";
        }

        // STEP 7: Save final combined result to MySQL

        UrlScan scan = new UrlScan();

        scan.setUrl(url);
        scan.setScannedUrl(url);
        scan.setPrediction(prediction);
        scan.setRiskScore(riskScore);
        scan.setRiskLevel(riskLevel);
        scan.setScannedAt(LocalDateTime.now());

        scan = repository.save(scan);

        // STEP 8: Prepare API response

        Map<String, Object> response = new HashMap<>();

        response.put("id", scan.getId());
        response.put("url", url);
        response.put("scannedUrl", url);

        response.put("prediction", prediction);
        response.put("riskScore", riskScore);
        response.put("riskLevel", riskLevel);

        response.put("scannedAt", scan.getScannedAt());

        response.put("expandedUrl", expandedUrl);
        response.put("expansionStatus", expansionStatus);

        response.put("ruleBasedScore", ruleScore);

        response.put("mlStatus", mlStatus);
        response.put("mlPrediction", mlPrediction);
        response.put("mlRiskLevel", mlRiskLevel);
        response.put("mlConfidence", mlConfidence);
        response.put("mlFeatures", mlFeatures);
        response.put("mlModel", mlModel);

        if (mlError != null) {
            response.put("mlError", mlError);
        }

        return response;
    }
}