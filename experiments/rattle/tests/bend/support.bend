def describe(+details: PGBytes) -> PGBytes:
  match details:
    case PGEndBytes{}: pg_text("Awaiting diagnostics")
    case PGByte{high, low, tail}: pg_append(pg_text("Evidence: "), PGByte{high, low, tail})
    case PGChunks{left, right}: pg_append(pg_text("Evidence: "), PGChunks{left, right})

def build(+inputs: PGInputs) -> PGIO:
  PGWrite{PGZero{}, pg_input(PGZero{}, inputs), PGWrite{PGNext{PGZero{}}, describe(pg_input(PGNext{PGZero{}}, inputs)), PGDone{}}}

def main(inputs):
  build(inputs)
