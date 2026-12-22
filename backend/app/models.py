
from typing import Literal

from pydantic import BaseModel, Field


# Python refuses to parse a file whose name holds a NUL character
NO_NUL = r"^[^\x00]*$"


class ScanRequest(BaseModel):

    filename: str = Field(
        default="submitted.py",
        max_length=255,
        pattern=NO_NUL
    )

    language: Literal["python", "cpp"] = "python"

    source_code: str = Field(
        min_length=1,
        max_length=100000
    )
