/* Copyright (C) 2014 Tal Aloni <tal.aloni.il@gmail.com>. All rights reserved.
 * 
 * You can redistribute this program and/or modify it under the terms of
 * the GNU Lesser Public License as published by the Free Software Foundation,
 * either version 3 of the License, or (at your option) any later version.
 * 
 * Modified by Cloudless Software in 2026 (see CHANGES.md).
 */
using System;
using System.Collections.Generic;
using System.Text;

namespace Cloudless.SMB
{
    public class UnsupportedInformationLevelException : Exception
    {
        public UnsupportedInformationLevelException() : base()
        {
        }

        public UnsupportedInformationLevelException(string message) : base(message)
        {
        }
    }
}
