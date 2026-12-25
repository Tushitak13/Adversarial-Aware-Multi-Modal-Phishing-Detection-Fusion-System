"""
Evaluation Harness - Phase 5 of Anushka's work.

Compares three approaches on the test dataset:
  (a) each individual detector alone (thresholded at 0.5)
  (b) a naive fixed-weight average of all 4 detector scores
  (c) the full 6-stage arbitration pipeline

Computes accuracy, precision, recall, F1 for each, and prints a
comparison table.
"""

import sys
import os

# allow importing from orchestration/ which is a sibling folder
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from orchestration.mocks import generate_all_detector_outputs
from orchestration.pipeline import run_pipeline
from test_dataset import TEST_DATASET


def label_from_score(score, threshold=0.5):
    """Turn a numeric score into a phishing/safe label using a threshold."""
    return "phishing" if score >= threshold else "safe"


def compute_metrics(predictions, true_labels):
    """
    predictions, true_labels: lists of "phishing"/"safe" strings, same length.
    Returns accuracy, precision, recall, f1, and a confusion matrix dict.
    Treats "phishing" as the positive class.
    """
    tp = fp = tn = fn = 0

    for pred, true in zip(predictions, true_labels):
        if pred == "phishing" and true == "phishing":
            tp += 1
        elif pred == "phishing" and true == "safe":
            fp += 1
        elif pred == "safe" and true == "safe":
            tn += 1
        elif pred == "safe" and true == "phishing":
            fn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 else 0.0)

    return {
        "accuracy": round(accuracy, 3),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn}
    }


def evaluate_single_detector(detector_name, dataset):
    """Approach (a): use only one detector's score, thresholded at 0.5."""
    predictions = []
    true_labels = []

    for entry in dataset:
        detector_outputs = generate_all_detector_outputs(entry["scenario"])
        score = detector_outputs[detector_name]["score"]
        predictions.append(label_from_score(score))
        true_labels.append(entry["true_label"])

    return compute_metrics(predictions, true_labels)


def evaluate_naive_average(dataset):
    """Approach (b): simple average of all 4 detector scores, thresholded."""
    predictions = []
    true_labels = []

    for entry in dataset:
        detector_outputs = generate_all_detector_outputs(entry["scenario"])
        scores = [d["score"] for d in detector_outputs.values()]
        avg_score = sum(scores) / len(scores)
        predictions.append(label_from_score(avg_score))
        true_labels.append(entry["true_label"])

    return compute_metrics(predictions, true_labels)


def evaluate_full_pipeline(dataset, uncertain_as="safe"):
    """
    Approach (c): the full 6-stage arbitration pipeline.
    uncertain_as: how to score an "uncertain" decision ("safe" or "phishing").
    """
    predictions = []
    true_labels = []

    for entry in dataset:
        result = run_pipeline(entry["url"], scenario=entry["scenario"])
        decision = result["final_decision"]["final_decision"]

        if decision == "phishing":
            predicted_label = "phishing"
        elif decision == "uncertain":
            predicted_label = uncertain_as
        else:
            predicted_label = "safe"

        predictions.append(predicted_label)
        true_labels.append(entry["true_label"])

    return compute_metrics(predictions, true_labels)


def print_comparison_table(results):
    """results: dict of {approach_name: metrics_dict}"""
    print(f"\n{'Approach':<25} {'Accuracy':<10} {'Precision':<10} {'Recall':<10} {'F1':<10}")
    print("-" * 65)
    for name, metrics in results.items():
        print(f"{name:<25} {metrics['accuracy']:<10} {metrics['precision']:<10} "
              f"{metrics['recall']:<10} {metrics['f1']:<10}")

def save_results_csv(results, path):
    """Saves the comparison table as a CSV file (opens in Excel)."""
    import csv
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Approach", "Accuracy", "Precision", "Recall", "F1",
                         "TP", "FP", "TN", "FN"])
        for name, m in results.items():
            cm = m["confusion_matrix"]
            writer.writerow([name, m["accuracy"], m["precision"], m["recall"],
                             m["f1"], cm["tp"], cm["fp"], cm["tn"], cm["fn"]])


def save_results_chart(results, path):
    """Saves a grouped bar chart comparing all approaches."""
    import matplotlib
    matplotlib.use("Agg")  # lets it save images without opening a window
    import matplotlib.pyplot as plt

    names = list(results.keys())
    metric_names = ["accuracy", "precision", "recall", "f1"]
    width = 0.2
    x = list(range(len(names)))

    fig, ax = plt.subplots(figsize=(11, 5))
    for i, metric in enumerate(metric_names):
        values = [results[n][metric] for n in names]
        positions = [p + i * width for p in x]
        ax.bar(positions, values, width, label=metric.capitalize())

    ax.set_xticks([p + 1.5 * width for p in x])
    ax.set_xticklabels(names, rotation=20)
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Score")
    ax.set_title("Detector comparison: single detectors vs naive average vs full pipeline")
    ax.legend()
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()
if __name__ == "__main__":
    results = {}

    for detector_name in ["visual", "semantic", "url", "behavior"]:
        results[f"{detector_name} alone"] = evaluate_single_detector(detector_name, TEST_DATASET)

    results["naive average"] = evaluate_naive_average(TEST_DATASET)
    results["full pipeline"] = evaluate_full_pipeline(TEST_DATASET)
    results["pipeline (uncertain=phishing)"] = evaluate_full_pipeline(
        TEST_DATASET, uncertain_as="phishing")

    print_comparison_table(results)

    print("\n--- Full details ---")
    for name, metrics in results.items():
        print(f"\n{name}: {metrics}")
    out_dir = os.path.dirname(__file__)
    save_results_csv(results, os.path.join(out_dir, "benchmark_results.csv"))
    save_results_chart(results, os.path.join(out_dir, "benchmark_chart.png"))
    print("\nSaved benchmark_results.csv and benchmark_chart.png in the evaluation folder")

    save_results_csv(results, "benchmark_results.csv")
    save_results_chart(results, "benchmark_chart.png")
    