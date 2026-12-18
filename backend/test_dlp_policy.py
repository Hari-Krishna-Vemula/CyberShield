
from backend.dlp_policy import determine_action

test_scores = [0, 20, 45, 65, 80, 100]

print("CyberShield DLP Policy Test")
print("---------------------------")

for score in test_scores:
    result = determine_action(score)

    print(
        f"Risk Score: {score} | "
        f"Action: {result['action']} | "
        f"Reason: {result['reason']}"
    )
