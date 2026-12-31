def title(value: PGBytes) -> PGBytes:
  match value:
    case PGEndBytes{}: pg_text("Investigating")
    case PGByte{high, low, tail}: pg_text("Confirmed")
    case PGChunks{left, right}: pg_text("Confirmed")

def build(+inputs: PGInputs) -> PGIO:
  PGWrite{PGZero{}, title(pg_input(PGNext{PGZero{}}, inputs)), PGWrite{PGNext{PGZero{}}, pg_input(PGNext{PGZero{}}, inputs), PGDone{}}}

def main(inputs):
  build(inputs)
