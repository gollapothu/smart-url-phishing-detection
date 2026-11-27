package com.phishing.detection.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import com.phishing.detection.entity.UrlScan;

public interface UrlScanRepository extends JpaRepository<UrlScan, Integer> {

}