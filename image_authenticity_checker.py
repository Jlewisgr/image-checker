# image_authenticity_checker.py

from PIL import Image, ExifTags
import os
import math


def get_metadata_score(image_path):
    score = 0
    findings = []

    try:
        image = Image.open(image_path)
        exif_data = image.getexif()

        if exif_data:
            score += 25
            findings.append("EXIF metadata found.")
        else:
            findings.append("No EXIF metadata found.")

        software_tag = None
        for tag_id, value in exif_data.items():
            tag = ExifTags.TAGS.get(tag_id, tag_id)
            if tag == "Software":
                software_tag = value

        if software_tag:
            findings.append(f"Software tag found: {software_tag}")
            suspicious_words = ["photoshop", "gimp", "canva", "ai", "stable", "midjourney"]
            if any(word in str(software_tag).lower() for word in suspicious_words):
                score -= 20
                findings.append("Possible editing software detected.")
            else:
                score += 10

    except Exception as e:
        findings.append(f"Metadata check failed: {e}")

    return score, findings


def get_file_score(image_path):
    score = 0
    findings = []

    try:
        file_size = os.path.getsize(image_path)

        if file_size > 100_000:
            score += 15
            findings.append("File size appears normal.")
        else:
            score -= 10
            findings.append("File size is unusually small.")

        image = Image.open(image_path)
        width, height = image.size

        if width >= 500 and height >= 500:
            score += 15
            findings.append(f"Image resolution appears normal: {width}x{height}")
        else:
            score -= 10
            findings.append(f"Image resolution is low: {width}x{height}")

    except Exception as e:
        findings.append(f"File check failed: {e}")

    return score, findings


def calculate_entropy(image_path):
    findings = []
    score = 0

    try:
        image = Image.open(image_path).convert("L")
        histogram = image.histogram()
        total_pixels = sum(histogram)

        entropy = 0
        for count in histogram:
            if count:
                probability = count / total_pixels
                entropy -= probability * math.log2(probability)

        findings.append(f"Image entropy: {entropy:.2f}")

        if 6.5 <= entropy <= 7.9:
            score += 25
            findings.append("Entropy is within a normal photo-like range.")
        else:
            score -= 15
            findings.append("Entropy is outside the typical range and may be suspicious.")

    except Exception as e:
        findings.append(f"Entropy check failed: {e}")

    return score, findings


def analyze_image(image_path):
    total_score = 50
    all_findings = []

    metadata_score, metadata_findings = get_metadata_score(image_path)
    file_score, file_findings = get_file_score(image_path)
    entropy_score, entropy_findings = calculate_entropy(image_path)

    total_score += metadata_score + file_score + entropy_score
    confidence = max(0, min(100, total_score))

    if confidence >= 75:
        result = "Likely authentic"
    elif confidence >= 45:
        result = "Inconclusive"
    else:
        result = "Potentially manipulated or AI-generated"

    all_findings.extend(metadata_findings)
    all_findings.extend(file_findings)
    all_findings.extend(entropy_findings)

    return {
        "file": image_path,
        "result": result,
        "confidence": confidence,
        "findings": all_findings
    }


if __name__ == "__main__":
    image_path = input("Enter image file path: ")

    report = analyze_image(image_path)

    print("\nImage Authenticity Report")
    print("-------------------------")
    print(f"File: {report['file']}")
    print(f"Result: {report['result']}")
    print(f"Confidence Score: {report['confidence']}%")

    print("\nFindings:")
    for finding in report["findings"]:
        print(f"- {finding}")
