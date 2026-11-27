package com.phishing.detection.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "url_scans")
public class UrlScan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "scan_id")
    private Integer id;

    @Column(name = "url", nullable = false, length = 2048)
    private String url;

    @Column(name = "scanned_url", nullable = false, columnDefinition = "TEXT")
    private String scannedUrl;

    private String prediction;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Column(name = "risk_level")
    private String riskLevel;

    @Column(name = "scan_date")
    private LocalDateTime scannedAt;

    public UrlScan() {
    }

    @PrePersist
    public void copyUrl() {
        if (this.scannedUrl == null) {
            this.scannedUrl = this.url;
        }
    }

    public Integer getId() {
        return id;
    }

    public void setId(Integer id) {
        this.id = id;
    }

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }

    public String getScannedUrl() {
        return scannedUrl;
    }

    public void setScannedUrl(String scannedUrl) {
        this.scannedUrl = scannedUrl;
    }

    public String getPrediction() {
        return prediction;
    }

    public void setPrediction(String prediction) {
        this.prediction = prediction;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(int riskScore) {
        this.riskScore = riskScore;
    }

    public String getRiskLevel() {
        return riskLevel;
    }

    public void setRiskLevel(String riskLevel) {
        this.riskLevel = riskLevel;
    }

    public LocalDateTime getScannedAt() {
        return scannedAt;
    }

    public void setScannedAt(LocalDateTime scannedAt) {
        this.scannedAt = scannedAt;
    }
}