package com.phishing.detection;

import java.util.List;
import java.util.Optional;

import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.phishing.detection.entity.UrlScan;
import com.phishing.detection.repository.UrlScanRepository;

@RestController
@RequestMapping("/api")
public class ScanHistoryController {

    private final UrlScanRepository urlScanRepository;

    public ScanHistoryController(UrlScanRepository urlScanRepository) {
        this.urlScanRepository = urlScanRepository;
    }

    // Get complete URL scan history
    @GetMapping("/history")
    public ResponseEntity<List<UrlScan>> getScanHistory() {

        List<UrlScan> history = urlScanRepository.findAll(
            Sort.by(Sort.Direction.DESC, "id")
        );

        return ResponseEntity.ok(history);
    }

    // Get scan details using scan ID
    @GetMapping("/history/{id}")
    public ResponseEntity<?> getScanById(@PathVariable Integer id) {

        Optional<UrlScan> scan = urlScanRepository.findById(id);

        if (scan.isPresent()) {
            return ResponseEntity.ok(scan.get());
        }

        return ResponseEntity
                .status(HttpStatus.NOT_FOUND)
                .body("Scan record not found for ID: " + id);
    }
}