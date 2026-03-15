import sys
from reconforge.main import main


def cli():
    """
    Entry point for ReconForge.
    Usage: python reconforge.py example.com
    """
    if len(sys.argv) != 2:
        print("Usage: python reconforge.py <target-domain>")
        sys.exit(1)

    target = sys.argv[1].strip()
    main(target)


if __name__ == "__main__":
    cli()

