from getpass import getpass

from backend.database import SessionLocal
from backend.models import User


def promote_admin():
    db = SessionLocal()

    try:
        print("\nCyberShield - Admin Account Provisioning")
        print("----------------------------------------")

        email = input("Enter registered account email: ").strip().lower()

        if not email:
            print("Email cannot be empty.")
            return

        user = db.query(User).filter(
            User.email == email
        ).first()

        if not user:
            print("Account not found.")
            return

        print("\nAccount found:")
        print(f"Username: {user.username}")
        print(f"Email: {user.email}")
        print(f"Current role: {user.role}")

        if user.role == "admin":
            print("\nThis account is already an administrator.")
            return

        confirmation = getpass(
            "\nEnter PROMOTE-ADMIN to confirm: "
        )

        if confirmation != "PROMOTE-ADMIN":
            print("Operation cancelled.")
            return

        user.role = "admin"

        db.commit()
        db.refresh(user)

        print("\nSUCCESS!")
        print(f"Account: {user.email}")
        print(f"New role: {user.role}")

    except Exception as error:
        db.rollback()
        print(f"Admin promotion failed: {error}")

    finally:
        db.close()


if __name__ == "__main__":
    promote_admin()