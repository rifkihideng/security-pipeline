def deeply_nested(value):
    # Deliberately deeply nested conditions for the nesting detector.
    if value > 0:
        if value > 1:
            if value > 2:
                if value > 3:
                    if value > 4:
                        if value > 5:
                            return "very deep"
    return "shallow"
