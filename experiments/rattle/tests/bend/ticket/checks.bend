type Ticket is Data:
  Missing{}
  Published{id: PGBytes}

def first_write(value: PGIO) -> Ticket:
  match value:
    case PGWrite{index, bytes, next}:
      match index:
        case PGZero{}: Published{bytes}
        case PGNext{pred}: Missing{}
    case other: Missing{}

def count_writes(value: PGIO) -> PGIndex:
  match value:
    case PGWrite{index, bytes, next}: PGNext{count_writes(next)}
    case other: PGZero{}

def normal(value: PGIO) -> Bool:
  match value:
    case PGWrite{index, bytes, next}: normal(next)
    case PGDone{}: True{}
    case other: False{}

law ticket_id:
  {(x => first_write(main(x))) == (x => Published{pg_input(PGZero{}, x)}) : PGInputs -> Ticket}

law both_records:
  {(x => count_writes(main(x))) == (x => PGNext{PGNext{PGZero{}}}) : PGInputs -> PGIndex}

law finish:
  {(x => normal(main(x))) == (x => True{}) : PGInputs -> Bool}
